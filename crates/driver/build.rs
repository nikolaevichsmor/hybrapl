fn main() -> Result<(), wdk_build::ConfigError> {
    // Configure WDK include/lib paths and kernel driver linker switches
    wdk_build::configure_wdk_binary_build()?;

    // Compile SEH-guarded RDMSR/WRMSR helpers with strict kernel-mode flags (zero CRT / zero XMM).
    // Use /Od (no leaf-frame elision) so MSVC always emits a 16-byte-aligned stack prolog in .pdata
    // for __C_specific_handler / RtlUnwindEx when an unimplemented MSR raises #GP in Ring 0.
    println!("cargo:rerun-if-changed=src/seh_msr.c");
    cc::Build::new()
        .file("src/seh_msr.c")
        .opt_level(0)
        .flag("/kernel")
        .flag("/GS-")
        .flag("/Zl")
        .flag("/Oi")
        .warnings(false)
        .compile("hybrapl_seh_msr");

    // Mandatory for PsSetCreateProcessNotifyRoutineEx (prevents STATUS_ACCESS_DENIED 0xC0000022)
    println!("cargo:rustc-cdylib-link-arg=/INTEGRITYCHECK");

    // Link official WDK static helper libraries:
    // - aux_klib.lib: AuxKlibInitialize + AuxKlibGetSystemFirmwareTable ('ACPI', 'MCFG')
    // - wdmsec.lib:   WdmlibIoCreateDeviceSecure (Admin/SYSTEM SDDL enforcement)
    println!("cargo:rustc-link-lib=aux_klib");
    println!("cargo:rustc-link-lib=wdmsec");

    Ok(())
}
