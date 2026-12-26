/* SEH-guarded MSR accessors for Windows x64 kernel mode (no CRT headers or runtime). */

unsigned __int64 __readmsr(unsigned long reg);
void __writemsr(unsigned long reg, unsigned __int64 val);
#pragma intrinsic(__readmsr, __writemsr)

unsigned char hybrapl_safe_rdmsr(unsigned int msr, unsigned __int64 *out_val) {
    if (!out_val) {
        return 0;
    }
    __try {
        *out_val = __readmsr(msr);
        return 1;
    } __except (1) {
        *out_val = 0;
        return 0;
    }
}

unsigned char hybrapl_safe_wrmsr(unsigned int msr, unsigned __int64 val) {
    __try {
        __writemsr(msr, val);
        return 1;
    } __except (1) {
        return 0;
    }
}
