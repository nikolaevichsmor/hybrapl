#![no_std]

//! WDM entry points, IOCTL dispatch, AC/DC callback, and delayed EC settle timer.

extern crate alloc;
extern crate wdk_panic;

mod ffi;
mod hw;
mod steer;
mod topology;

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::{size_of, MaybeUninit};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use hybrapl_abi::{
    HybRaplStatus, PowerProfilePair, SteerRuleTable, ABI_VERSION, BOOT_CFG_POWER_LOADED,
    BOOT_CFG_RULES_LOADED, DOS_DEVICE_NAME_UTF16, FILE_DEVICE_HYBRAPL, IOCTL_HYBRAPL_GET_STATUS,
    IOCTL_HYBRAPL_GET_STEER_RULES, IOCTL_HYBRAPL_RESTORE_BOOT_POWER,
    IOCTL_HYBRAPL_SET_POWER_PROFILE, IOCTL_HYBRAPL_SET_STEER_RULES, NT_DEVICE_NAME_UTF16,
};
use hybrapl_core::rapl::compute_auto_power_profile;
use wdk_alloc::WdkAllocator;
use wdk_sys::ntddk::{
    ExAllocatePool2, ExCreateCallback, ExFreePool, ExRegisterCallback, ExUnregisterCallback,
    IoCreateSymbolicLink, IoDeleteDevice, IoDeleteSymbolicLink, IofCompleteRequest,
    KeAcquireSpinLockRaiseToDpc, KeCancelTimer, KeFlushQueuedDpcs, KeInitializeDpc,
    KeInitializeSpinLock, KeInitializeTimer, KeReleaseSpinLock, KeSetTimer, ObfDereferenceObject,
    PoRegisterPowerSettingCallback, PoUnregisterPowerSettingCallback, ZwClose, ZwOpenKey,
    ZwQueryValueKey,
};
use wdk_sys::{
    DEVICE_OBJECT, DO_BUFFERED_IO, DO_DEVICE_INITIALIZING, DRIVER_OBJECT, GUID, HANDLE, IRP,
    IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL, KDPC, KSPIN_LOCK, KTIMER, LARGE_INTEGER,
    NTSTATUS, OBJECT_ATTRIBUTES, PCALLBACK_OBJECT, PCUNICODE_STRING, PDEVICE_OBJECT,
    POOL_FLAG_NON_PAGED, UNICODE_STRING,
};

use crate::ffi::{
    unicode_from_static_nul, KeyValuePartialInfoHeader, RawObjectAttributes,
    WdmlibIoCreateDeviceSecure, CALLBACK_POWER_STATE_UTF16, GUID_ACDC_POWER_SOURCE_CONST,
    GUID_CONSOLE_DISPLAY_STATE_CONST, GUID_DEVCLASS_HYBRAPL, KEY_READ_ACCESS,
    KEY_VALUE_PARTIAL_INFO_CLASS, OBJ_CASE_INSENSITIVE_FLAG, OBJ_KERNEL_HANDLE_FLAG,
    POOL_TAG_HYBRAPL, PO_CB_SYSTEM_STATE_LOCK, REG_BINARY_TYPE, REG_DWORD_TYPE,
    SDDL_ADMIN_ONLY_UTF16,
};
use crate::hw::DualRaplEngine;

#[global_allocator]
static GLOBAL_ALLOCATOR: WdkAllocator = WdkAllocator;

pub static ENGINE: DualRaplEngine = DualRaplEngine::new();
static POWER_CB_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static DISPLAY_CB_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static POWER_STATE_CB_OBJ: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static POWER_STATE_CB_REG: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

struct StaticKernelTimer {
    lock: UnsafeCell<KSPIN_LOCK>,
    timer: UnsafeCell<MaybeUninit<KTIMER>>,
    dpc: UnsafeCell<MaybeUninit<KDPC>>,
}

unsafe impl Sync for StaticKernelTimer {}

static EC_SETTLE_TIMER: StaticKernelTimer = StaticKernelTimer {
    lock: UnsafeCell::new(0),
    timer: UnsafeCell::new(MaybeUninit::uninit()),
    dpc: UnsafeCell::new(MaybeUninit::uninit()),
};
static TIMER_READY: AtomicBool = AtomicBool::new(false);
static TIMER_STOPPING: AtomicBool = AtomicBool::new(false);
static SETTLE_NEXT_STEP: AtomicU32 = AtomicU32::new(0);
static SETTLE_MAX_STEPS: AtomicU32 = AtomicU32::new(0);

/// Finite relative delays (100ns units) for post-event / post-boot MMIO settle checks:
/// `+0.6s`, `+2.0s`, `+6.0s`, `+15.0s`, `+30.0s`, `+60.0s`, `+90.0s`, then `0.00%` idle.
const SETTLE_DELAYS_100NS: [i64; 7] = [
    -6_000_000,
    -14_000_000,
    -40_000_000,
    -90_000_000,
    -150_000_000,
    -300_000_000,
    -300_000_000,
];
const SHORT_SETTLE_STEPS: u32 = 4;
const EXTENDED_SETTLE_STEPS: u32 = 7;

static SUBKEY_PARAMETERS_UTF16: &[u16] = &[
    b'\\' as u16,
    b'P' as u16,
    b'a' as u16,
    b'r' as u16,
    b'a' as u16,
    b'm' as u16,
    b'e' as u16,
    b't' as u16,
    b'e' as u16,
    b'r' as u16,
    b's' as u16,
];
static VAL_AUTO_POWER_UTF16: &[u16] = &[
    b'A' as u16,
    b'u' as u16,
    b't' as u16,
    b'o' as u16,
    b'P' as u16,
    b'o' as u16,
    b'w' as u16,
    b'e' as u16,
    b'r' as u16,
    0,
];
static VAL_POWER_PROFILE_UTF16: &[u16] = &[
    b'P' as u16,
    b'o' as u16,
    b'w' as u16,
    b'e' as u16,
    b'r' as u16,
    b'P' as u16,
    b'r' as u16,
    b'o' as u16,
    b'f' as u16,
    b'i' as u16,
    b'l' as u16,
    b'e' as u16,
    0,
];
static VAL_STEER_RULES_UTF16: &[u16] = &[
    b'S' as u16,
    b't' as u16,
    b'e' as u16,
    b'e' as u16,
    b'r' as u16,
    b'R' as u16,
    b'u' as u16,
    b'l' as u16,
    b'e' as u16,
    b's' as u16,
    0,
];

fn arm_ec_settle_steps(requested_steps: u32) {
    if !ENGINE.rapl_enabled() || !TIMER_READY.load(Ordering::Acquire) {
        return;
    }
    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(EC_SETTLE_TIMER.lock.get()) };
    if !TIMER_STOPPING.load(Ordering::Acquire) && TIMER_READY.load(Ordering::Acquire) {
        let old_next = SETTLE_NEXT_STEP.load(Ordering::Relaxed);
        let old_max = SETTLE_MAX_STEPS.load(Ordering::Relaxed);
        let old_rem = old_max.saturating_sub(old_next);
        let max_cap = SETTLE_DELAYS_100NS.len() as u32;
        let new_max = requested_steps.max(1 + old_rem).min(max_cap);
        SETTLE_NEXT_STEP.store(1, Ordering::Release);
        SETTLE_MAX_STEPS.store(new_max, Ordering::Release);
        let due = LARGE_INTEGER {
            QuadPart: SETTLE_DELAYS_100NS[0],
        };
        unsafe {
            let _ = KeSetTimer(
                EC_SETTLE_TIMER.timer.get().cast::<KTIMER>(),
                due,
                EC_SETTLE_TIMER.dpc.get().cast::<KDPC>(),
            );
        }
    }
    unsafe {
        KeReleaseSpinLock(EC_SETTLE_TIMER.lock.get(), irql);
    }
}

pub(crate) fn arm_ec_settle_guard() {
    arm_ec_settle_steps(SHORT_SETTLE_STEPS);
}

pub(crate) fn arm_ec_settle_extended() {
    arm_ec_settle_steps(EXTENDED_SETTLE_STEPS);
}

unsafe extern "C" fn ec_settle_dpc_routine(
    _dpc: *mut KDPC,
    _deferred_context: *mut c_void,
    _system_arg1: *mut c_void,
    _system_arg2: *mut c_void,
) {
    if TIMER_STOPPING.load(Ordering::Acquire) {
        return;
    }
    ENGINE.reapply_active_for_settle();

    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(EC_SETTLE_TIMER.lock.get()) };
    if !TIMER_STOPPING.load(Ordering::Acquire) && TIMER_READY.load(Ordering::Acquire) {
        let step = SETTLE_NEXT_STEP.load(Ordering::Relaxed) as usize;
        let max_steps =
            (SETTLE_MAX_STEPS.load(Ordering::Relaxed) as usize).min(SETTLE_DELAYS_100NS.len());
        if step > 0 && step < max_steps {
            SETTLE_NEXT_STEP.store((step + 1) as u32, Ordering::Release);
            let due = LARGE_INTEGER {
                QuadPart: SETTLE_DELAYS_100NS[step],
            };
            unsafe {
                let _ = KeSetTimer(
                    EC_SETTLE_TIMER.timer.get().cast::<KTIMER>(),
                    due,
                    EC_SETTLE_TIMER.dpc.get().cast::<KDPC>(),
                );
            }
        } else {
            SETTLE_NEXT_STEP.store(0, Ordering::Release);
            SETTLE_MAX_STEPS.store(0, Ordering::Release);
        }
    }
    unsafe {
        KeReleaseSpinLock(EC_SETTLE_TIMER.lock.get(), irql);
    }
}

const STATUS_SUCCESS_NT: NTSTATUS = 0;
const STATUS_INVALID_DEVICE_REQUEST_NT: NTSTATUS = -1073741808i32; // 0xC0000010
const STATUS_BUFFER_TOO_SMALL_NT: NTSTATUS = -1073741789i32; // 0xC0000023
const STATUS_INVALID_PARAMETER_NT: NTSTATUS = -1073741811i32; // 0xC000000D
const STATUS_INSUFFICIENT_RESOURCES_NT: NTSTATUS = -1073741670i32; // 0xC000009A

#[export_name = "DriverEntry"]
pub unsafe extern "system" fn driver_entry(
    driver: &mut DRIVER_OBJECT,
    registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    let mut dev_name = unicode_from_static_nul(NT_DEVICE_NAME_UTF16);
    let mut sym_name = unicode_from_static_nul(DOS_DEVICE_NAME_UTF16);
    let sddl = unicode_from_static_nul(SDDL_ADMIN_ONLY_UTF16);

    let mut device_obj: PDEVICE_OBJECT = null_mut();
    let st = unsafe {
        WdmlibIoCreateDeviceSecure(
            driver,
            0,
            &mut dev_name,
            FILE_DEVICE_HYBRAPL,
            0,
            0,
            &sddl,
            &GUID_DEVCLASS_HYBRAPL,
            &mut device_obj,
        )
    };
    if st < 0 || device_obj.is_null() {
        return st;
    }

    let sym_st = unsafe { IoCreateSymbolicLink(&mut sym_name, &mut dev_name) };
    if sym_st < 0 {
        unsafe {
            IoDeleteDevice(device_obj);
        }
        return sym_st;
    }

    unsafe {
        (*device_obj).Flags |= DO_BUFFERED_IO;
    }

    let topo = topology::discover_cpu_topology();
    unsafe {
        ENGINE.init(&topo);
    }

    let steer_st = unsafe { steer::init_steerer(device_obj) };
    if steer_st < 0 {
        unsafe {
            ENGINE.shutdown();
            let _ = IoDeleteSymbolicLink(&mut sym_name);
            IoDeleteDevice(device_obj);
        }
        return steer_st;
    }

    TIMER_STOPPING.store(false, Ordering::Release);
    SETTLE_NEXT_STEP.store(0, Ordering::Release);
    SETTLE_MAX_STEPS.store(0, Ordering::Release);
    unsafe {
        KeInitializeSpinLock(EC_SETTLE_TIMER.lock.get());
        KeInitializeTimer(EC_SETTLE_TIMER.timer.get().cast::<KTIMER>());
        KeInitializeDpc(
            EC_SETTLE_TIMER.dpc.get().cast::<KDPC>(),
            Some(ec_settle_dpc_routine),
            null_mut(),
        );
    }
    TIMER_READY.store(true, Ordering::Release);

    let mut pwr_handle: *mut c_void = null_mut();
    let pwr_st = unsafe {
        PoRegisterPowerSettingCallback(
            device_obj,
            &GUID_ACDC_POWER_SOURCE_CONST,
            Some(on_acdc_power_callback),
            null_mut(),
            &mut pwr_handle,
        )
    };
    if pwr_st >= 0 && !pwr_handle.is_null() {
        POWER_CB_HANDLE.store(pwr_handle, Ordering::Release);
        ENGINE.mark_acdc_callback_registered();
    }

    // Subscribe to Modern Standby (S0ix) display-on transitions so EC clamps after wake are lifted
    let mut disp_handle: *mut c_void = null_mut();
    let disp_st = unsafe {
        PoRegisterPowerSettingCallback(
            device_obj,
            &GUID_CONSOLE_DISPLAY_STATE_CONST,
            Some(on_display_state_callback),
            null_mut(),
            &mut disp_handle,
        )
    };
    if disp_st >= 0 && !disp_handle.is_null() {
        DISPLAY_CB_HANDLE.store(disp_handle, Ordering::Release);
    }

    // Subscribe to classic S3/S4 sleep resume via \Callback\PowerState
    unsafe {
        register_sleep_resume_callback();
    }

    unsafe {
        load_boot_registry_config(registry_path);
    }

    driver.DriverUnload = Some(driver_unload);
    driver.MajorFunction[IRP_MJ_CREATE as usize] = Some(dispatch_create_close);
    driver.MajorFunction[IRP_MJ_CLOSE as usize] = Some(dispatch_create_close);
    driver.MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] = Some(dispatch_device_control);

    unsafe {
        (*device_obj).Flags &= !DO_DEVICE_INITIALIZING;
    }

    STATUS_SUCCESS_NT
}

unsafe fn register_sleep_resume_callback() {
    let mut cb_name = unicode_from_static_nul(CALLBACK_POWER_STATE_UTF16);
    let mut oa = RawObjectAttributes {
        length: size_of::<RawObjectAttributes>() as u32,
        _pad0: 0,
        root_directory: null_mut(),
        object_name: &mut cb_name,
        attributes: OBJ_CASE_INSENSITIVE_FLAG | OBJ_KERNEL_HANDLE_FLAG,
        _pad1: 0,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut cb_obj: PCALLBACK_OBJECT = null_mut();
    let st = unsafe {
        ExCreateCallback(
            &mut cb_obj,
            (&mut oa as *mut RawObjectAttributes).cast::<OBJECT_ATTRIBUTES>(),
            0, // do not create, open existing \Callback\PowerState
            1, // AllowMultipleCallbacks
        )
    };
    if st >= 0 && !cb_obj.is_null() {
        let reg = unsafe { ExRegisterCallback(cb_obj, Some(on_power_state_callback), null_mut()) };
        if !reg.is_null() {
            POWER_STATE_CB_OBJ.store(cb_obj.cast::<c_void>(), Ordering::Release);
            POWER_STATE_CB_REG.store(reg, Ordering::Release);
        } else {
            unsafe {
                ObfDereferenceObject(cb_obj.cast::<c_void>());
            }
        }
    }
}

unsafe extern "C" fn driver_unload(driver: *mut DRIVER_OBJECT) {
    // 1. Unregister all power & sleep callbacks first so none of them can re-arm SETTLE_TIMER
    let pwr = POWER_CB_HANDLE.swap(null_mut(), Ordering::AcqRel);
    if !pwr.is_null() {
        unsafe {
            let _ = PoUnregisterPowerSettingCallback(pwr);
        }
    }

    let disp = DISPLAY_CB_HANDLE.swap(null_mut(), Ordering::AcqRel);
    if !disp.is_null() {
        unsafe {
            let _ = PoUnregisterPowerSettingCallback(disp);
        }
    }

    let ps_reg = POWER_STATE_CB_REG.swap(null_mut(), Ordering::AcqRel);
    if !ps_reg.is_null() {
        unsafe {
            ExUnregisterCallback(ps_reg);
        }
    }
    let ps_obj = POWER_STATE_CB_OBJ.swap(null_mut(), Ordering::AcqRel);
    if !ps_obj.is_null() {
        unsafe {
            ObfDereferenceObject(ps_obj);
        }
    }

    // 2. Atomically stop and cancel the timer under EC_SETTLE_TIMER.lock so ec_settle_dpc_routine
    //    can never re-arm it after KeCancelTimer, then drain all queued DPCs across all CPUs.
    if TIMER_READY.load(Ordering::Acquire) {
        let irql = unsafe { KeAcquireSpinLockRaiseToDpc(EC_SETTLE_TIMER.lock.get()) };
        TIMER_STOPPING.store(true, Ordering::SeqCst);
        TIMER_READY.store(false, Ordering::Release);
        SETTLE_NEXT_STEP.store(0, Ordering::Release);
        SETTLE_MAX_STEPS.store(0, Ordering::Release);
        unsafe {
            let _ = KeCancelTimer(EC_SETTLE_TIMER.timer.get().cast::<KTIMER>());
            KeReleaseSpinLock(EC_SETTLE_TIMER.lock.get(), irql);
            KeFlushQueuedDpcs();
            let _ = KeCancelTimer(EC_SETTLE_TIMER.timer.get().cast::<KTIMER>());
            KeFlushQueuedDpcs();
        }
    } else {
        TIMER_STOPPING.store(true, Ordering::SeqCst);
    }

    unsafe {
        steer::shutdown_steerer();
        ENGINE.shutdown();
    }

    let mut sym_name = unicode_from_static_nul(DOS_DEVICE_NAME_UTF16);
    unsafe {
        let _ = IoDeleteSymbolicLink(&mut sym_name);
        if !driver.is_null() && !(*driver).DeviceObject.is_null() {
            IoDeleteDevice((*driver).DeviceObject);
        }
    }
}

unsafe extern "C" fn on_acdc_power_callback(
    setting_guid: *const GUID,
    value: *mut c_void,
    value_length: u32,
    _context: *mut c_void,
) -> NTSTATUS {
    if !setting_guid.is_null() && !value.is_null() && value_length >= 4 {
        let condition = unsafe { *(value as *const u32) };
        // SYSTEM_POWER_CONDITION: 0 == PoAc (AC plugged in), 1 == PoDc (Battery)
        let is_ac = condition == 0;
        ENGINE.on_power_source_change(is_ac);
        arm_ec_settle_guard();
    }
    STATUS_SUCCESS_NT
}

unsafe extern "C" fn on_display_state_callback(
    setting_guid: *const GUID,
    value: *mut c_void,
    value_length: u32,
    _context: *mut c_void,
) -> NTSTATUS {
    if !setting_guid.is_null() && !value.is_null() && value_length >= 4 {
        let display_state = unsafe { *(value as *const u32) };
        // 1 == Display On (covers Modern Standby S0ix wake when AC/DC source did not change)
        if display_state == 1 {
            ENGINE.reapply_active_for_settle();
            arm_ec_settle_guard();
        }
    }
    STATUS_SUCCESS_NT
}

unsafe extern "C" fn on_power_state_callback(
    _context: *mut c_void,
    arg1: *mut c_void,
    arg2: *mut c_void,
) {
    // PO_CB_SYSTEM_STATE_LOCK (3) with Argument2 == 1 signals resume to S0 from S3/S4 sleep
    if (arg1 as usize) == PO_CB_SYSTEM_STATE_LOCK && (arg2 as usize) == 1 {
        ENGINE.reapply_active_for_settle();
        arm_ec_settle_guard();
    }
}

unsafe extern "C" fn dispatch_create_close(_device: *mut DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = STATUS_SUCCESS_NT;
        (*irp).IoStatus.Information = 0;
        IofCompleteRequest(irp, 0);
    }
    STATUS_SUCCESS_NT
}

#[inline]
unsafe fn current_irp_stack_location(irp: *mut IRP) -> *mut wdk_sys::IO_STACK_LOCATION {
    unsafe {
        (*irp)
            .Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation
    }
}

unsafe extern "C" fn dispatch_device_control(
    _device: *mut DEVICE_OBJECT,
    irp: *mut IRP,
) -> NTSTATUS {
    let stack = unsafe { current_irp_stack_location(irp) };
    if stack.is_null() {
        unsafe {
            (*irp).IoStatus.__bindgen_anon_1.Status = STATUS_INVALID_PARAMETER_NT;
            (*irp).IoStatus.Information = 0;
            IofCompleteRequest(irp, 0);
        }
        return STATUS_INVALID_PARAMETER_NT;
    }

    let dic = unsafe { &(*stack).Parameters.DeviceIoControl };
    let code = dic.IoControlCode;
    let in_len = dic.InputBufferLength as usize;
    let out_len = dic.OutputBufferLength as usize;
    let sys_buf = unsafe { (*irp).AssociatedIrp.SystemBuffer };

    let mut status: NTSTATUS = STATUS_SUCCESS_NT;
    let mut info: usize = 0;

    match code {
        IOCTL_HYBRAPL_GET_STATUS => {
            if out_len < size_of::<HybRaplStatus>() || sys_buf.is_null() {
                status = STATUS_BUFFER_TOO_SMALL_NT;
            } else {
                let snap = current_status_snapshot();
                unsafe {
                    core::ptr::write_unaligned(sys_buf.cast::<HybRaplStatus>(), snap);
                }
                info = size_of::<HybRaplStatus>();
            }
        }
        IOCTL_HYBRAPL_SET_POWER_PROFILE => {
            if in_len < size_of::<PowerProfilePair>()
                || out_len < size_of::<HybRaplStatus>()
                || sys_buf.is_null()
            {
                status = STATUS_BUFFER_TOO_SMALL_NT;
            } else {
                let req = unsafe { core::ptr::read_unaligned(sys_buf.cast::<PowerProfilePair>()) };
                status = ENGINE.apply_profile_pair(&req);
                if status >= 0 {
                    arm_ec_settle_guard();
                    let snap = current_status_snapshot();
                    unsafe {
                        core::ptr::write_unaligned(sys_buf.cast::<HybRaplStatus>(), snap);
                    }
                    info = size_of::<HybRaplStatus>();
                }
            }
        }
        IOCTL_HYBRAPL_RESTORE_BOOT_POWER => {
            if out_len < size_of::<HybRaplStatus>() || sys_buf.is_null() {
                status = STATUS_BUFFER_TOO_SMALL_NT;
            } else {
                if TIMER_READY.load(Ordering::Acquire) {
                    let irql = unsafe { KeAcquireSpinLockRaiseToDpc(EC_SETTLE_TIMER.lock.get()) };
                    SETTLE_NEXT_STEP.store(0, Ordering::Release);
                    SETTLE_MAX_STEPS.store(0, Ordering::Release);
                    unsafe {
                        let _ = KeCancelTimer(EC_SETTLE_TIMER.timer.get().cast::<KTIMER>());
                        KeReleaseSpinLock(EC_SETTLE_TIMER.lock.get(), irql);
                    }
                }
                ENGINE.restore_boot_snapshot();
                let snap = current_status_snapshot();
                unsafe {
                    core::ptr::write_unaligned(sys_buf.cast::<HybRaplStatus>(), snap);
                }
                info = size_of::<HybRaplStatus>();
            }
        }
        IOCTL_HYBRAPL_SET_STEER_RULES => {
            if in_len < size_of::<SteerRuleTable>() || sys_buf.is_null() {
                status = STATUS_BUFFER_TOO_SMALL_NT;
            } else {
                // Heap-allocate temporary copy (~3 KB) in NonPagedPoolNx to keep kernel stack < 1 KB!
                let tmp = unsafe {
                    ExAllocatePool2(
                        POOL_FLAG_NON_PAGED,
                        size_of::<SteerRuleTable>() as u64,
                        POOL_TAG_HYBRAPL,
                    ) as *mut SteerRuleTable
                };
                if tmp.is_null() {
                    status = STATUS_INSUFFICIENT_RESOURCES_NT;
                } else {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            sys_buf.cast::<u8>(),
                            tmp.cast::<u8>(),
                            size_of::<SteerRuleTable>(),
                        );
                    }
                    let res = unsafe { steer::set_rules(&*tmp) };
                    unsafe {
                        ExFreePool(tmp.cast::<c_void>());
                    }
                    if res.is_err() {
                        status = STATUS_INVALID_PARAMETER_NT;
                    }
                }
            }
        }
        IOCTL_HYBRAPL_GET_STEER_RULES => {
            if out_len < size_of::<SteerRuleTable>() || sys_buf.is_null() {
                status = STATUS_BUFFER_TOO_SMALL_NT;
            } else {
                let tmp = unsafe {
                    ExAllocatePool2(
                        POOL_FLAG_NON_PAGED,
                        size_of::<SteerRuleTable>() as u64,
                        POOL_TAG_HYBRAPL,
                    ) as *mut SteerRuleTable
                };
                if tmp.is_null() {
                    status = STATUS_INSUFFICIENT_RESOURCES_NT;
                } else {
                    unsafe {
                        core::ptr::write_bytes(tmp.cast::<u8>(), 0, size_of::<SteerRuleTable>());
                        steer::get_rules(&mut *tmp);
                        core::ptr::copy_nonoverlapping(
                            tmp.cast::<u8>(),
                            sys_buf.cast::<u8>(),
                            size_of::<SteerRuleTable>(),
                        );
                        ExFreePool(tmp.cast::<c_void>());
                    }
                    info = size_of::<SteerRuleTable>();
                }
            }
        }
        _ => {
            status = STATUS_INVALID_DEVICE_REQUEST_NT;
        }
    }

    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = status;
        (*irp).IoStatus.Information = info as u64;
        IofCompleteRequest(irp, 0);
    }
    status
}

fn current_status_snapshot() -> HybRaplStatus {
    ENGINE.snapshot_status(
        steer::active_rule_count(),
        steer::is_auto_bg_enabled(),
        steer::PROCESSES_INSPECTED.load(Ordering::Relaxed),
        steer::PROCESSES_STEERED.load(Ordering::Relaxed),
        steer::WORKITEMS_DROPPED.load(Ordering::Relaxed),
    )
}

unsafe fn load_boot_registry_config(registry_path: PCUNICODE_STRING) {
    if registry_path.is_null() {
        return;
    }
    let reg = unsafe { &*registry_path };
    if reg.Buffer.is_null() || reg.Length < 2 || reg.Length > 1024 {
        return;
    }

    let base_u16_len = (reg.Length as usize) / 2;
    let total_u16_len = base_u16_len + SUBKEY_PARAMETERS_UTF16.len();
    let total_bytes = total_u16_len * 2;

    let path_buf = unsafe {
        ExAllocatePool2(POOL_FLAG_NON_PAGED, total_bytes as u64, POOL_TAG_HYBRAPL) as *mut u16
    };
    if path_buf.is_null() {
        return;
    }

    unsafe {
        core::ptr::copy_nonoverlapping(reg.Buffer, path_buf, base_u16_len);
        core::ptr::copy_nonoverlapping(
            SUBKEY_PARAMETERS_UTF16.as_ptr(),
            path_buf.add(base_u16_len),
            SUBKEY_PARAMETERS_UTF16.len(),
        );
    }

    let mut params_ustr = UNICODE_STRING {
        Length: total_bytes as u16,
        MaximumLength: total_bytes as u16,
        Buffer: path_buf,
    };

    let mut oa = RawObjectAttributes {
        length: size_of::<RawObjectAttributes>() as u32,
        _pad0: 0,
        root_directory: null_mut(),
        object_name: &mut params_ustr,
        attributes: OBJ_CASE_INSENSITIVE_FLAG | OBJ_KERNEL_HANDLE_FLAG,
        _pad1: 0,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };

    let mut key_handle: HANDLE = null_mut();
    let open_st = unsafe {
        ZwOpenKey(
            &mut key_handle,
            KEY_READ_ACCESS,
            (&mut oa as *mut RawObjectAttributes).cast::<OBJECT_ATTRIBUTES>(),
        )
    };
    unsafe {
        ExFreePool(path_buf.cast::<c_void>());
    }
    if open_st < 0 || key_handle.is_null() {
        return;
    }

    let max_buf_len = 32 + size_of::<SteerRuleTable>();
    let val_buf = unsafe {
        ExAllocatePool2(POOL_FLAG_NON_PAGED, max_buf_len as u64, POOL_TAG_HYBRAPL) as *mut u8
    };
    if val_buf.is_null() {
        unsafe {
            let _ = ZwClose(key_handle);
        }
        return;
    }

    let mut loaded_mask = 0u8;

    // 1. Check `PowerProfile` (REG_BINARY) or fallback `AutoPower` (REG_DWORD == 1)
    let mut pwr_name = unicode_from_static_nul(VAL_POWER_PROFILE_UTF16);
    let mut res_len = 0u32;
    let st_pwr = unsafe {
        ZwQueryValueKey(
            key_handle,
            &mut pwr_name,
            KEY_VALUE_PARTIAL_INFO_CLASS,
            val_buf.cast::<c_void>(),
            max_buf_len as u32,
            &mut res_len,
        )
    };
    if st_pwr >= 0 && (res_len as usize) >= 12 + size_of::<PowerProfilePair>() {
        let hdr = unsafe { core::ptr::read_unaligned(val_buf.cast::<KeyValuePartialInfoHeader>()) };
        if hdr.value_type == REG_BINARY_TYPE
            && (hdr.data_length as usize) == size_of::<PowerProfilePair>()
        {
            let pair =
                unsafe { core::ptr::read_unaligned(val_buf.add(12).cast::<PowerProfilePair>()) };
            if pair.abi_version == ABI_VERSION && ENGINE.apply_profile_pair(&pair) >= 0 {
                loaded_mask |= BOOT_CFG_POWER_LOADED;
            }
        }
    }

    if (loaded_mask & BOOT_CFG_POWER_LOADED) == 0 {
        let mut auto_name = unicode_from_static_nul(VAL_AUTO_POWER_UTF16);
        res_len = 0;
        let st_auto = unsafe {
            ZwQueryValueKey(
                key_handle,
                &mut auto_name,
                KEY_VALUE_PARTIAL_INFO_CLASS,
                val_buf.cast::<c_void>(),
                max_buf_len as u32,
                &mut res_len,
            )
        };
        if st_auto >= 0 && res_len >= 16 {
            let hdr =
                unsafe { core::ptr::read_unaligned(val_buf.cast::<KeyValuePartialInfoHeader>()) };
            if hdr.value_type == REG_DWORD_TYPE && hdr.data_length == 4 {
                let flag = unsafe { core::ptr::read_unaligned(val_buf.add(12).cast::<u32>()) };
                if flag == 1 {
                    let (_, bounds) = ENGINE.units_and_bounds();
                    let pair = compute_auto_power_profile(bounds, 28_000, true);
                    if ENGINE.apply_profile_pair(&pair) >= 0 {
                        loaded_mask |= BOOT_CFG_POWER_LOADED;
                    }
                }
            }
        }
    }

    // 2. Check `SteerRules` (REG_BINARY)
    let mut rules_name = unicode_from_static_nul(VAL_STEER_RULES_UTF16);
    res_len = 0;
    let st_rules = unsafe {
        ZwQueryValueKey(
            key_handle,
            &mut rules_name,
            KEY_VALUE_PARTIAL_INFO_CLASS,
            val_buf.cast::<c_void>(),
            max_buf_len as u32,
            &mut res_len,
        )
    };
    if st_rules >= 0 && (res_len as usize) >= 12 + size_of::<SteerRuleTable>() {
        let hdr = unsafe { core::ptr::read_unaligned(val_buf.cast::<KeyValuePartialInfoHeader>()) };
        if hdr.value_type == REG_BINARY_TYPE
            && (hdr.data_length as usize) == size_of::<SteerRuleTable>()
        {
            let tbl_ptr = unsafe {
                ExAllocatePool2(
                    POOL_FLAG_NON_PAGED,
                    size_of::<SteerRuleTable>() as u64,
                    POOL_TAG_HYBRAPL,
                ) as *mut SteerRuleTable
            };
            if !tbl_ptr.is_null() {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        val_buf.add(12),
                        tbl_ptr.cast::<u8>(),
                        size_of::<SteerRuleTable>(),
                    );
                }
                if steer::set_rules(unsafe { &*tbl_ptr }).is_ok() {
                    loaded_mask |= BOOT_CFG_RULES_LOADED;
                }
                unsafe {
                    ExFreePool(tbl_ptr.cast::<c_void>());
                }
            }
        }
    }

    ENGINE
        .boot_config_loaded
        .store(loaded_mask, Ordering::Release);
    if (loaded_mask & BOOT_CFG_POWER_LOADED) != 0 {
        arm_ec_settle_extended();
    }

    unsafe {
        ExFreePool(val_buf.cast::<c_void>());
        let _ = ZwClose(key_handle);
    }
}
