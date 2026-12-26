//! Explicit `extern "system"` FFI declarations for documented Windows kernel
//! exports and optional static WDK libraries (`aux_klib.lib`, `wdmsec.lib`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use core::ffi::c_void;
use wdk_sys::{
    DEVICE_OBJECT, DRIVER_OBJECT, GUID, HANDLE, NTSTATUS, OBJECT_ATTRIBUTES, PCUNICODE_STRING,
    PDEVICE_OBJECT, POBJECT_TYPE, UNICODE_STRING,
};

pub const POOL_TAG_HYBRAPL: u32 = u32::from_le_bytes(*b"lRbH"); // 'HbRl' in poolmon

// ProcessInformationClass constants (ntddk / ntexapi)
pub const PROCESS_AFFINITY_MASK_CLASS: u32 = 21;
pub const PROCESS_POWER_THROTTLING_STATE_CLASS: u32 = 77;

pub const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
pub const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

pub const PROCESS_SET_INFORMATION_ACCESS: u32 = 0x0200;
pub const OBJ_CASE_INSENSITIVE_FLAG: u32 = 0x0000_0040;
pub const OBJ_KERNEL_HANDLE_FLAG: u32 = 0x0000_0200;
pub const KEY_READ_ACCESS: u32 = 0x0002_0019;
pub const KEY_VALUE_PARTIAL_INFO_CLASS: i32 = 2;
pub const REG_BINARY_TYPE: u32 = 3;
pub const REG_DWORD_TYPE: u32 = 4;

#[repr(C)]
pub struct RawObjectAttributes {
    pub length: u32,
    pub _pad0: u32,
    pub root_directory: HANDLE,
    pub object_name: *mut UNICODE_STRING,
    pub attributes: u32,
    pub _pad1: u32,
    pub security_descriptor: *mut c_void,
    pub security_quality_of_service: *mut c_void,
}

const _: [(); core::mem::size_of::<OBJECT_ATTRIBUTES>()] =
    [(); core::mem::size_of::<RawObjectAttributes>()];

#[repr(C)]
pub struct KeyValuePartialInfoHeader {
    pub title_index: u32,
    pub value_type: u32,
    pub data_length: u32,
}

const _: [(); 12] = [(); core::mem::size_of::<KeyValuePartialInfoHeader>()];

#[repr(C)]
pub struct ProcessPowerThrottlingState {
    pub version: u32,
    pub control_mask: u32,
    pub state_mask: u32,
}

/// `GUID_ACDC_POWER_SOURCE` = `{5D3E9A59-E9D5-4B00-A6BD-FF34FF516548}`
/// Callback Value is `SYSTEM_POWER_CONDITION` (`u32`): `0 = PoAc` (AC), `1 = PoDc` (Battery), `2 = PoHot` (UPS).
pub const GUID_ACDC_POWER_SOURCE_CONST: GUID = GUID {
    Data1: 0x5D3E_9A59,
    Data2: 0xE9D5,
    Data3: 0x4B00,
    Data4: [0xA6, 0xBD, 0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48],
};

/// `GUID_CONSOLE_DISPLAY_STATE` = `{6FE69556-704A-47A0-8F24-C28D936FDA47}` (from WDK `wdm.h`)
/// Callback Value (`u32`): `0 = Off`, `1 = On` (resume from Modern Standby S0ix), `2 = Dimmed`.
pub const GUID_CONSOLE_DISPLAY_STATE_CONST: GUID = GUID {
    Data1: 0x6FE6_9556,
    Data2: 0x704A,
    Data3: 0x47A0,
    Data4: [0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47],
};

/// `PO_CB_SYSTEM_STATE_LOCK` (from WDK `wdm.h`): `Argument2 == 1` signals resume to S0 from S3/S4.
pub const PO_CB_SYSTEM_STATE_LOCK: usize = 3;

/// `\Callback\PowerState\0` UTF-16 literal for `ExCreateCallback` / `ExRegisterCallback`.
pub const CALLBACK_POWER_STATE_UTF16: &[u16] = &[
    b'\\' as u16,
    b'C' as u16,
    b'a' as u16,
    b'l' as u16,
    b'l' as u16,
    b'b' as u16,
    b'a' as u16,
    b'c' as u16,
    b'k' as u16,
    b'\\' as u16,
    b'P' as u16,
    b'o' as u16,
    b'w' as u16,
    b'e' as u16,
    b'r' as u16,
    b'S' as u16,
    b't' as u16,
    b'a' as u16,
    b't' as u16,
    b'e' as u16,
    0,
];

/// Custom device class GUID for `WdmlibIoCreateDeviceSecure`: `{9B6E4A21-7C18-4D95-A4F1-38E2C19059A0}`
pub const GUID_DEVCLASS_HYBRAPL: GUID = GUID {
    Data1: 0x9B6E_4A21,
    Data2: 0x7C18,
    Data3: 0x4D95,
    Data4: [0xA4, 0xF1, 0x38, 0xE2, 0xC1, 0x90, 0x59, 0xA0],
};

/// Exact `"D:P(A;;GA;;;SY)(A;;GA;;;BA)\0"` UTF-16 literal (`SDDL_DEVOBJ_SYS_ALL_ADM_ALL`)
pub const SDDL_ADMIN_ONLY_UTF16: &[u16] = &[
    b'D' as u16,
    b':' as u16,
    b'P' as u16,
    b'(' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b'G' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b';' as u16,
    b'S' as u16,
    b'Y' as u16,
    b')' as u16,
    b'(' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b'G' as u16,
    b'A' as u16,
    b';' as u16,
    b';' as u16,
    b';' as u16,
    b'B' as u16,
    b'A' as u16,
    b')' as u16,
    0,
];

pub type FnZwSetInformationProcess = unsafe extern "system" fn(
    ProcessHandle: HANDLE,
    ProcessInformationClass: u32,
    ProcessInformation: *mut c_void,
    ProcessInformationLength: u32,
) -> NTSTATUS;

extern "system" {
    // aux_klib.lib
    pub fn AuxKlibInitialize() -> NTSTATUS;
    pub fn AuxKlibGetSystemFirmwareTable(
        FirmwareTableProviderSignature: u32,
        FirmwareTableID: u32,
        FirmwareTableBuffer: *mut c_void,
        BufferLength: u32,
        ReturnLength: *mut u32,
    ) -> NTSTATUS;

    // wdmsec.lib
    pub fn WdmlibIoCreateDeviceSecure(
        DriverObject: *mut DRIVER_OBJECT,
        DeviceExtensionSize: u32,
        DeviceName: *mut UNICODE_STRING,
        DeviceType: u32,
        DeviceCharacteristics: u32,
        Exclusive: u8,
        DefaultSDDLString: PCUNICODE_STRING,
        DeviceClassGuid: *const GUID,
        DeviceObject: *mut PDEVICE_OBJECT,
    ) -> NTSTATUS;

    // ntoskrnl.exe object / handle API
    pub static PsProcessType: *mut POBJECT_TYPE;

    pub fn ObOpenObjectByPointer(
        Object: *mut c_void,
        HandleAttributes: u32,
        PassedAccessState: *mut c_void,
        DesiredAccess: u32,
        ObjectType: POBJECT_TYPE,
        AccessMode: i8,
        Handle: *mut HANDLE,
    ) -> NTSTATUS;
}

extern "C" {
    // Compiled from src/seh_msr.c via MSVC SEH (__try / __except)
    pub fn hybrapl_safe_rdmsr(msr: u32, out_val: *mut u64) -> u8;
    pub fn hybrapl_safe_wrmsr(msr: u32, val: u64) -> u8;
}

/// Initializes a `UNICODE_STRING` over a static NUL-terminated `&'static [u16]` slice.
#[inline]
pub const fn unicode_from_static_nul(buf_with_nul: &'static [u16]) -> UNICODE_STRING {
    let char_len = if buf_with_nul.is_empty() {
        0
    } else {
        buf_with_nul.len() - 1
    };
    let byte_len = (char_len * 2) as u16;
    let max_len = (buf_with_nul.len() * 2) as u16;
    UNICODE_STRING {
        Length: byte_len,
        MaximumLength: max_len,
        Buffer: buf_with_nul.as_ptr() as *mut u16,
    }
}

/// Dummy marker to verify `DEVICE_OBJECT` import stays live
#[inline]
pub const fn _dev_size() -> usize {
    core::mem::size_of::<DEVICE_OBJECT>()
}
