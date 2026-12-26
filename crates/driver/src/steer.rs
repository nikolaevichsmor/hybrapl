//! Zero-polling Ring-0 process creation monitor (`PsSetCreateProcessNotifyRoutineEx`)
//! and bounded `PIO_WORKITEM` executor applying `EcoQoS` and E-core `ProcessAffinityMask`.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use hybrapl_abi::{
    SteerRuleTable, ABI_VERSION, MAX_STEER_RULES, RULE_ECOQOS, RULE_PIN_ECORES_ALWAYS,
    RULE_PIN_ECORES_DC, STEER_GLOBAL_AUTO_BG_HEURISTICS,
};
use hybrapl_core::matcher::{
    is_power_daemon_or_shell_trigger, parse_utf16_image_path, InheritPidTable,
};
use wdk_sys::ntddk::{
    ExAllocatePool2, ExFreePool, IoAllocateWorkItem, IoFreeWorkItem, IoQueueWorkItem,
    KeAcquireSpinLockRaiseToDpc, KeDelayExecutionThread, KeInitializeSpinLock, KeReleaseSpinLock,
    MmGetSystemRoutineAddress, ObfDereferenceObject, ObfReferenceObject,
    PsSetCreateProcessNotifyRoutineEx, ZwClose,
};
use wdk_sys::{
    DEVICE_OBJECT, HANDLE, KSPIN_LOCK, LARGE_INTEGER, NTSTATUS, PEPROCESS, PIO_WORKITEM,
    POOL_FLAG_NON_PAGED, PPS_CREATE_NOTIFY_INFO, WORK_QUEUE_TYPE,
};

use crate::ffi::{
    unicode_from_static_nul, FnZwSetInformationProcess, ObOpenObjectByPointer,
    ProcessPowerThrottlingState, PsProcessType, OBJ_KERNEL_HANDLE_FLAG, POOL_TAG_HYBRAPL,
    PROCESS_AFFINITY_MASK_CLASS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE_CLASS,
    PROCESS_SET_INFORMATION_ACCESS,
};
use crate::ENGINE;

const MAX_IN_FLIGHT_WORKITEMS: usize = 64;
const DELAYED_WORK_QUEUE: WORK_QUEUE_TYPE = 1; // DelayedWorkQueue

static ZW_SET_INFO_PROCESS_NAME: &[u16] = &[
    b'Z' as u16,
    b'w' as u16,
    b'S' as u16,
    b'e' as u16,
    b't' as u16,
    b'I' as u16,
    b'n' as u16,
    b'f' as u16,
    b'o' as u16,
    b'r' as u16,
    b'm' as u16,
    b'a' as u16,
    b't' as u16,
    b'i' as u16,
    b'o' as u16,
    b'n' as u16,
    b'P' as u16,
    b'r' as u16,
    b'o' as u16,
    b'c' as u16,
    b'e' as u16,
    b's' as u16,
    b's' as u16,
    0,
];

struct ProtectedRuleState {
    rules: SteerRuleTable,
    tree: InheritPidTable,
}

struct SpinProtectedState {
    lock: UnsafeCell<KSPIN_LOCK>,
    inner: UnsafeCell<ProtectedRuleState>,
}

unsafe impl Sync for SpinProtectedState {}

static STATE: SpinProtectedState = SpinProtectedState {
    lock: UnsafeCell::new(0),
    inner: UnsafeCell::new(ProtectedRuleState {
        rules: SteerRuleTable::empty(),
        tree: InheritPidTable::new(),
    }),
};

static CONTROL_DEVICE: AtomicPtr<DEVICE_OBJECT> = AtomicPtr::new(null_mut());
static ZW_SET_INFO_FN: AtomicUsize = AtomicUsize::new(0);
static NOTIFY_REGISTERED: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static IN_FLIGHT_WORKITEMS: AtomicUsize = AtomicUsize::new(0);

pub static PROCESSES_INSPECTED: AtomicU64 = AtomicU64::new(0);
pub static PROCESSES_STEERED: AtomicU64 = AtomicU64::new(0);
pub static WORKITEMS_DROPPED: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct SteerWorkContext {
    process: PEPROCESS,
    work_item: PIO_WORKITEM,
    flags: u8,
}

pub unsafe fn init_steerer(device: *mut DEVICE_OBJECT) -> NTSTATUS {
    unsafe {
        KeInitializeSpinLock(STATE.lock.get());
    }
    CONTROL_DEVICE.store(device, Ordering::Release);
    SHUTTING_DOWN.store(false, Ordering::Release);

    let mut fn_name = unicode_from_static_nul(ZW_SET_INFO_PROCESS_NAME);
    let ptr = unsafe { MmGetSystemRoutineAddress(&mut fn_name) };
    if !ptr.is_null() {
        ZW_SET_INFO_FN.store(ptr as usize, Ordering::Release);
    }

    let st = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(on_process_notify), 0) };
    if st >= 0 {
        NOTIFY_REGISTERED.store(true, Ordering::Release);
    }
    st
}

pub unsafe fn shutdown_steerer() {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);

    if NOTIFY_REGISTERED.swap(false, Ordering::AcqRel) {
        let _ = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(on_process_notify), 1) };
    }

    // Drain any in-flight PIO_WORKITEM callbacks before allowing DriverUnload to complete
    let mut interval = LARGE_INTEGER {
        QuadPart: -10_000, // 1 ms relative wait (100ns units)
    };
    while IN_FLIGHT_WORKITEMS.load(Ordering::Acquire) != 0 {
        let _ = unsafe { KeDelayExecutionThread(0, 0, &mut interval) };
    }

    CONTROL_DEVICE.store(null_mut(), Ordering::Release);
}

pub fn set_rules(new_table: &SteerRuleTable) -> Result<(), ()> {
    if new_table.abi_version != ABI_VERSION || (new_table.rule_count as usize) > MAX_STEER_RULES {
        return Err(());
    }
    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(STATE.lock.get()) };
    unsafe {
        let st = &mut *STATE.inner.get();
        st.rules = *new_table;
        if new_table.rule_count == 0 {
            st.tree.clear();
        }
        KeReleaseSpinLock(STATE.lock.get(), irql);
    }
    Ok(())
}

pub fn get_rules(out: &mut SteerRuleTable) {
    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(STATE.lock.get()) };
    unsafe {
        *out = (*STATE.inner.get()).rules;
        KeReleaseSpinLock(STATE.lock.get(), irql);
    }
}

pub fn active_rule_count() -> u8 {
    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(STATE.lock.get()) };
    let count = unsafe { (*STATE.inner.get()).rules.rule_count };
    unsafe {
        KeReleaseSpinLock(STATE.lock.get(), irql);
    }
    count.min(MAX_STEER_RULES as u32) as u8
}

pub fn is_auto_bg_enabled() -> bool {
    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(STATE.lock.get()) };
    let gf = unsafe { (*STATE.inner.get()).rules.global_flags };
    unsafe {
        KeReleaseSpinLock(STATE.lock.get(), irql);
    }
    (gf & STEER_GLOBAL_AUTO_BG_HEURISTICS) != 0
}

unsafe extern "C" fn on_process_notify(
    process: PEPROCESS,
    process_id: HANDLE,
    create_info: PPS_CREATE_NOTIFY_INFO,
) {
    let pid = process_id as usize;
    if pid <= 4 {
        return;
    }

    if create_info.is_null() {
        // Process exit: purge PID from tree inheritance table
        let irql = unsafe { KeAcquireSpinLockRaiseToDpc(STATE.lock.get()) };
        unsafe {
            (*STATE.inner.get()).tree.remove(pid);
            KeReleaseSpinLock(STATE.lock.get(), irql);
        }
        return;
    }

    if SHUTTING_DOWN.load(Ordering::Acquire) {
        return;
    }

    PROCESSES_INSPECTED.fetch_add(1, Ordering::Relaxed);

    let info = unsafe { &*create_info };
    let parent_pid = info.ParentProcessId as usize;
    let img_ptr = info.ImageFileName;
    if img_ptr.is_null() {
        return;
    }
    let img_ustr = unsafe { &*img_ptr };
    if img_ustr.Buffer.is_null() || img_ustr.Length < 2 {
        return;
    }
    let u16_len = (img_ustr.Length as usize) / 2;
    let path_slice = unsafe { core::slice::from_raw_parts(img_ustr.Buffer, u16_len) };

    // Parse UTF-16 path (PagedPool) into a stack-only NonPaged summary at PASSIVE_LEVEL
    // BEFORE raising IRQL to DISPATCH_LEVEL via KeAcquireSpinLockRaiseToDpc.
    let parsed = parse_utf16_image_path(path_slice);

    // Re-arm the finite post-boot / OEM settle ladder when late-starting thermal/power
    // daemons (e.g. ipfsvc.exe, LITSSVC.exe) or desktop login (explorer.exe) spawn.
    if is_power_daemon_or_shell_trigger(&parsed) {
        crate::arm_ec_settle_extended();
    }

    // Fast O(1) NonPaged spinlock match (< 200 ns, zero heap allocation, zero PagedPool touch)
    let matched_flags = {
        let irql = unsafe { KeAcquireSpinLockRaiseToDpc(STATE.lock.get()) };
        let res = unsafe {
            let st = &mut *STATE.inner.get();
            st.tree
                .on_process_create_parsed(pid, parent_pid, &parsed, &st.rules)
        };
        unsafe {
            KeReleaseSpinLock(STATE.lock.get(), irql);
        }
        res
    };

    let Some(flags) = matched_flags else {
        return;
    };

    // Enforce bounded work-item queue to prevent NonPagedPoolNx exhaustion under fork storms
    let prev = IN_FLIGHT_WORKITEMS.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_IN_FLIGHT_WORKITEMS || SHUTTING_DOWN.load(Ordering::Acquire) {
        IN_FLIGHT_WORKITEMS.fetch_sub(1, Ordering::AcqRel);
        WORKITEMS_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let dev = CONTROL_DEVICE.load(Ordering::Acquire);
    if dev.is_null() {
        IN_FLIGHT_WORKITEMS.fetch_sub(1, Ordering::AcqRel);
        return;
    }

    let wi = unsafe { IoAllocateWorkItem(dev) };
    if wi.is_null() {
        IN_FLIGHT_WORKITEMS.fetch_sub(1, Ordering::AcqRel);
        WORKITEMS_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let ctx = unsafe {
        ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            size_of::<SteerWorkContext>() as u64,
            POOL_TAG_HYBRAPL,
        ) as *mut SteerWorkContext
    };
    if ctx.is_null() {
        unsafe {
            IoFreeWorkItem(wi);
        }
        IN_FLIGHT_WORKITEMS.fetch_sub(1, Ordering::AcqRel);
        WORKITEMS_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }

    unsafe {
        ObfReferenceObject(process.cast::<c_void>());
        (*ctx).process = process;
        (*ctx).work_item = wi;
        (*ctx).flags = flags;
        IoQueueWorkItem(wi, Some(steer_work_routine), DELAYED_WORK_QUEUE, ctx.cast());
    }
}

unsafe extern "C" fn steer_work_routine(_device: *mut DEVICE_OBJECT, context: *mut c_void) {
    if context.is_null() {
        IN_FLIGHT_WORKITEMS.fetch_sub(1, Ordering::AcqRel);
        return;
    }

    let ctx = unsafe { &*(context as *mut SteerWorkContext) };
    let process = ctx.process;
    let wi = ctx.work_item;
    let flags = ctx.flags;

    let zw_addr = ZW_SET_INFO_FN.load(Ordering::Acquire);
    if zw_addr != 0 && !SHUTTING_DOWN.load(Ordering::Acquire) {
        let zw_set_info: FnZwSetInformationProcess = unsafe { core::mem::transmute(zw_addr) };
        let mut h_proc: HANDLE = null_mut();
        let obj_type = unsafe { *PsProcessType };
        let st = unsafe {
            ObOpenObjectByPointer(
                process.cast::<c_void>(),
                OBJ_KERNEL_HANDLE_FLAG,
                null_mut(),
                PROCESS_SET_INFORMATION_ACCESS,
                obj_type,
                0, // KernelMode
                &mut h_proc,
            )
        };

        if st >= 0 && !h_proc.is_null() {
            let mut applied_any = false;

            if (flags & RULE_ECOQOS) != 0 {
                let mut throttle = ProcessPowerThrottlingState {
                    version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
                    control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                    state_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
                };
                let r = unsafe {
                    zw_set_info(
                        h_proc,
                        PROCESS_POWER_THROTTLING_STATE_CLASS,
                        (&mut throttle as *mut ProcessPowerThrottlingState).cast(),
                        size_of::<ProcessPowerThrottlingState>() as u32,
                    )
                };
                if r >= 0 {
                    applied_any = true;
                }
            }

            let ecore_mask = ENGINE.ecore_mask.load(Ordering::Relaxed);
            let on_ac = ENGINE.on_ac_power.load(Ordering::Relaxed);
            let want_pin = (flags & RULE_PIN_ECORES_ALWAYS) != 0
                || ((flags & RULE_PIN_ECORES_DC) != 0 && !on_ac);

            if want_pin && ecore_mask != 0 {
                let mut aff_mask: usize = ecore_mask as usize;
                let r = unsafe {
                    zw_set_info(
                        h_proc,
                        PROCESS_AFFINITY_MASK_CLASS,
                        (&mut aff_mask as *mut usize).cast(),
                        size_of::<usize>() as u32,
                    )
                };
                if r >= 0 {
                    applied_any = true;
                }
            }

            if applied_any {
                PROCESSES_STEERED.fetch_add(1, Ordering::Relaxed);
            }

            unsafe {
                let _ = ZwClose(h_proc);
            }
        }
    }

    unsafe {
        ObfDereferenceObject(process.cast::<c_void>());
        IoFreeWorkItem(wi);
        ExFreePool(context);
    }
    IN_FLIGHT_WORKITEMS.fetch_sub(1, Ordering::AcqRel);
}
