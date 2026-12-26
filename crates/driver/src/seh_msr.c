/* SEH-guarded MSR accessors for Windows x64 kernel mode (no CRT headers or runtime).
 *
 * Compiled with /Od and __declspec(noinline) inner frames so MSVC always emits a full
 * 16-byte-aligned stack allocation in .pdata/.xdata for __C_specific_handler / RtlUnwindEx
 * without clobbering caller non-volatile registers when an MSR raises #GP under VBS/Hyper-V.
 */

unsigned __int64 __readmsr(unsigned long reg);
void __writemsr(unsigned long reg, unsigned __int64 val);
#pragma intrinsic(__readmsr, __writemsr)

static __declspec(noinline) unsigned char rdmsr_seh_frame(
    unsigned int msr,
    unsigned __int64 *out_val
) {
    volatile unsigned __int64 anchor = 0;
    __try {
        anchor = __readmsr(msr);
        *out_val = anchor;
        return 1;
    } __except (1) {
        *out_val = 0;
        return 0;
    }
}

static __declspec(noinline) unsigned char wrmsr_seh_frame(
    unsigned int msr,
    unsigned __int64 val
) {
    volatile unsigned int anchor = msr;
    __try {
        __writemsr(anchor, val);
        return 1;
    } __except (1) {
        return 0;
    }
}

__declspec(noinline) unsigned char hybrapl_safe_rdmsr(
    unsigned int msr,
    unsigned __int64 *out_val
) {
    if (!out_val) {
        return 0;
    }
    return rdmsr_seh_frame(msr, out_val);
}

__declspec(noinline) unsigned char hybrapl_safe_wrmsr(
    unsigned int msr,
    unsigned __int64 val
) {
    return wrmsr_seh_frame(msr, val);
}
