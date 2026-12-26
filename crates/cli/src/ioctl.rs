//! Safe Win32 `DeviceIoControl` client wrapper for `\\.\HybRapl`.

use std::io;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use hybrapl_abi::{
    HybRaplStatus, PowerProfilePair, SteerRuleTable, ABI_VERSION, IOCTL_HYBRAPL_GET_STATUS,
    IOCTL_HYBRAPL_GET_STEER_RULES, IOCTL_HYBRAPL_RESTORE_BOOT_POWER,
    IOCTL_HYBRAPL_SET_POWER_PROFILE, IOCTL_HYBRAPL_SET_STEER_RULES, WIN32_DEVICE_PATH,
};

type Handle = *mut core::ffi::c_void;
const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const core::ffi::c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: Handle,
    ) -> Handle;

    fn DeviceIoControl(
        h_device: Handle,
        dw_io_control_code: u32,
        lp_in_buffer: *const core::ffi::c_void,
        n_in_buffer_size: u32,
        lp_out_buffer: *mut core::ffi::c_void,
        n_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;

    fn CloseHandle(h_object: Handle) -> i32;
}

pub struct DriverClient {
    handle: Handle,
}

impl Drop for DriverClient {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

impl DriverClient {
    pub fn open(write_access: bool) -> io::Result<Self> {
        let mut wide: Vec<u16> = WIN32_DEVICE_PATH.encode_utf16().collect();
        wide.push(0);
        let access = if write_access {
            GENERIC_READ | GENERIC_WRITE
        } else {
            GENERIC_READ
        };
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    pub fn get_status(&self) -> io::Result<HybRaplStatus> {
        let mut out: HybRaplStatus = unsafe { zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_HYBRAPL_GET_STATUS,
                null(),
                0,
                (&mut out as *mut HybRaplStatus).cast(),
                size_of::<HybRaplStatus>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if returned as usize != size_of::<HybRaplStatus>() || out.abi_version != ABI_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "driver ABI version or status size mismatch",
            ));
        }
        Ok(out)
    }

    pub fn set_power_profile(&self, profile: &PowerProfilePair) -> io::Result<HybRaplStatus> {
        let mut out: HybRaplStatus = unsafe { zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_HYBRAPL_SET_POWER_PROFILE,
                (profile as *const PowerProfilePair).cast(),
                size_of::<PowerProfilePair>() as u32,
                (&mut out as *mut HybRaplStatus).cast(),
                size_of::<HybRaplStatus>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(out)
    }

    pub fn restore_boot_power(&self) -> io::Result<HybRaplStatus> {
        let mut out: HybRaplStatus = unsafe { zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_HYBRAPL_RESTORE_BOOT_POWER,
                null(),
                0,
                (&mut out as *mut HybRaplStatus).cast(),
                size_of::<HybRaplStatus>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(out)
    }

    pub fn set_steer_rules(&self, table: &SteerRuleTable) -> io::Result<()> {
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_HYBRAPL_SET_STEER_RULES,
                (table as *const SteerRuleTable).cast(),
                size_of::<SteerRuleTable>() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn get_steer_rules(&self) -> io::Result<SteerRuleTable> {
        let mut out = SteerRuleTable::empty();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_HYBRAPL_GET_STEER_RULES,
                null(),
                0,
                (&mut out as *mut SteerRuleTable).cast(),
                size_of::<SteerRuleTable>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(out)
    }
}
