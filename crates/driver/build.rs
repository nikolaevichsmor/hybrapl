fn main() -> Result<(), wdk_build::ConfigError> {
    // Configure WDK include/lib paths and kernel driver linker switches
    wdk_build::configure_wdk_binary_build()?;

    // Mandatory for PsSetCreateProcessNotifyRoutineEx (prevents STATUS_ACCESS_DENIED 0xC0000022)
    println!("cargo:rustc-cdylib-link-arg=/INTEGRITYCHECK");

    // Link official WDK static helper libraries:
    // - aux_klib.lib: AuxKlibInitialize + AuxKlibGetSystemFirmwareTable ('ACPI', 'MCFG')
    // - wdmsec.lib:   WdmlibIoCreateDeviceSecure (Admin/SYSTEM SDDL enforcement)
    println!("cargo:rustc-link-lib=aux_klib");
    println!("cargo:rustc-link-lib=wdmsec");

    Ok(())
}
