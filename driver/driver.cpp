#include "hypervisor.h"

static VCPU_DATA* g_Vcpus = nullptr;
static ULONG g_CpuCount = 0;

static volatile LONG64 g_ExitCount = 0;
static volatile LONG64 g_FirstUnexpectedReason = -1;
static volatile UINT64 g_FirstUnexpectedQual = 0;
static volatile UINT64 g_FirstUnexpectedRip = 0;
static volatile UINT64 g_LastExitReason = 0;
static volatile UINT64 g_LastExitRip = 0;

static UINT64 VmxRead(ULONG field) {
    size_t val = 0;
    __vmx_vmread(field, &val);
    return val;
}

static void VmxWrite(ULONG field, UINT64 val) {
    __vmx_vmwrite(field, val);
}

static void InjectGp() {
    VmxWrite(VM_ENTRY_INTR_INFO_FIELD, 0x80000B0DULL);
    VmxWrite(VM_ENTRY_EXCEPTION_ERROR_CODE, 0);
}

static void InjectUd() {
    VmxWrite(VM_ENTRY_INTR_INFO_FIELD, 0x80000306ULL);
}

static BOOLEAN DevirtualizeCurrentExit(GUEST_REGS* regs, UINT64 target_rip) {
    regs->rip = target_rip;
    regs->rsp = VmxRead(GUEST_RSP);
    regs->rflags = VmxRead(GUEST_RFLAGS);
    __writemsr(MSR_IA32_FS_BASE, VmxRead(GUEST_FS_BASE));
    __writemsr(MSR_IA32_GS_BASE, VmxRead(GUEST_GS_BASE));
    return FALSE;
}

static UINT32 AdjustControls(UINT32 desired, ULONG msr_id) {
    UINT64 msr = __readmsr(msr_id);
    UINT32 allowed0 = (UINT32)(msr & 0xFFFFFFFFULL);
    UINT32 allowed1 = (UINT32)(msr >> 32);
    return (desired | allowed0) & allowed1;
}

static UINT64 GetSegmentBase(UINT16 selector, UINT64 gdt_base) {
    if ((selector & ~0x7) == 0) return 0;
    UINT8* entry = (UINT8*)(gdt_base + (selector & ~0x7));
    UINT64 base = (UINT64)entry[2]
        | ((UINT64)entry[3] << 8)
        | ((UINT64)entry[4] << 16)
        | ((UINT64)entry[7] << 24);
    if ((entry[5] & 0x10) == 0) {
        base |= ((UINT64)(*(UINT32*)(entry + 8)) << 32);
    }
    return base;
}

static UINT32 GetSegmentAccessRights(UINT16 selector) {
    if ((selector & ~0x7) == 0) return 0x10000;
    UINT32 ar = (AsmLoadAccessRights(selector) >> 8) & 0xF0FF;
    return ar ? ar : 0x10000;
}

static BOOLEAN IsVmxSupported() {
    int regs[4] = { 0 };
    __cpuid(regs, 1);
    if ((regs[2] & (1 << 5)) == 0) return FALSE;

    UINT64 feat = __readmsr(MSR_IA32_FEATURE_CONTROL);
    if ((feat & 1) == 0) {
        __writemsr(MSR_IA32_FEATURE_CONTROL, feat | 0x5);
    } else if ((feat & (1 << 2)) == 0) {
        return FALSE;
    }
    return TRUE;
}

static void SetupVmcs(VCPU_DATA* vcpu) {
    UINT64 basic = __readmsr(MSR_IA32_VMX_BASIC);
    BOOLEAN use_true = ((basic >> 55) & 1) != 0;

    UINT32 pin_ctl = AdjustControls(0, use_true ? MSR_IA32_VMX_TRUE_PINBASED : MSR_IA32_VMX_PINBASED_CTLS);
    UINT32 proc_ctl = AdjustControls((1U << 28) | (1U << 31), use_true ? MSR_IA32_VMX_TRUE_PROCBASED : MSR_IA32_VMX_PROCBASED_CTLS);
    UINT32 proc_ctl2 = AdjustControls((1U << 3) | (1U << 12) | (1U << 20), MSR_IA32_VMX_PROCBASED_CTLS2);
    UINT32 exit_ctl = AdjustControls((1U << 9) | (1U << 15), use_true ? MSR_IA32_VMX_TRUE_EXIT : MSR_IA32_VMX_EXIT_CTLS);
    UINT32 entry_ctl = AdjustControls(1U << 9, use_true ? MSR_IA32_VMX_TRUE_ENTRY : MSR_IA32_VMX_ENTRY_CTLS);

    VmxWrite(PIN_BASED_VM_EXEC_CTRL, pin_ctl);
    VmxWrite(CPU_BASED_VM_EXEC_CTRL, proc_ctl);
    VmxWrite(SECONDARY_VM_EXEC_CTRL, proc_ctl2);
    VmxWrite(VM_EXIT_CONTROLS, exit_ctl);
    VmxWrite(VM_ENTRY_CONTROLS, entry_ctl);
    VmxWrite(MSR_BITMAP, vcpu->MsrBitmapPa);
    VmxWrite(XSS_EXITING_BITMAP, vcpu->XssBitmapPa);
    VmxWrite(VMCS_LINK_POINTER, ~0ULL);

    DESCRIPTOR_TABLE_REG gdtr = { 0 }, idtr = { 0 };
    AsmSgdt(&gdtr);
    AsmSidt(&idtr);

    UINT16 cs = AsmReadCs(), ss = AsmReadSs(), ds = AsmReadDs(), es = AsmReadEs();
    UINT16 fs = AsmReadFs(), gs = AsmReadGs(), ldtr = AsmReadLdtr(), tr = AsmReadTr();

    VmxWrite(GUEST_ES_SELECTOR, es);
    VmxWrite(GUEST_CS_SELECTOR, cs);
    VmxWrite(GUEST_SS_SELECTOR, ss);
    VmxWrite(GUEST_DS_SELECTOR, ds);
    VmxWrite(GUEST_FS_SELECTOR, fs);
    VmxWrite(GUEST_GS_SELECTOR, gs);
    VmxWrite(GUEST_LDTR_SELECTOR, ldtr);
    VmxWrite(GUEST_TR_SELECTOR, tr);

    VmxWrite(GUEST_ES_LIMIT, __segmentlimit(es));
    VmxWrite(GUEST_CS_LIMIT, __segmentlimit(cs));
    VmxWrite(GUEST_SS_LIMIT, __segmentlimit(ss));
    VmxWrite(GUEST_DS_LIMIT, __segmentlimit(ds));
    VmxWrite(GUEST_FS_LIMIT, __segmentlimit(fs));
    VmxWrite(GUEST_GS_LIMIT, __segmentlimit(gs));
    VmxWrite(GUEST_LDTR_LIMIT, __segmentlimit(ldtr));
    VmxWrite(GUEST_TR_LIMIT, __segmentlimit(tr));
    VmxWrite(GUEST_GDTR_LIMIT, gdtr.Limit);
    VmxWrite(GUEST_IDTR_LIMIT, idtr.Limit);

    VmxWrite(GUEST_ES_AR_BYTES, GetSegmentAccessRights(es));
    VmxWrite(GUEST_CS_AR_BYTES, GetSegmentAccessRights(cs));
    VmxWrite(GUEST_SS_AR_BYTES, GetSegmentAccessRights(ss));
    VmxWrite(GUEST_DS_AR_BYTES, GetSegmentAccessRights(ds));
    VmxWrite(GUEST_FS_AR_BYTES, GetSegmentAccessRights(fs));
    VmxWrite(GUEST_GS_AR_BYTES, GetSegmentAccessRights(gs));
    VmxWrite(GUEST_LDTR_AR_BYTES, GetSegmentAccessRights(ldtr));
    VmxWrite(GUEST_TR_AR_BYTES, GetSegmentAccessRights(tr));

    VmxWrite(GUEST_ES_BASE, 0);
    VmxWrite(GUEST_CS_BASE, 0);
    VmxWrite(GUEST_SS_BASE, 0);
    VmxWrite(GUEST_DS_BASE, 0);
    VmxWrite(GUEST_FS_BASE, __readmsr(MSR_IA32_FS_BASE));
    VmxWrite(GUEST_GS_BASE, __readmsr(MSR_IA32_GS_BASE));
    VmxWrite(GUEST_LDTR_BASE, GetSegmentBase(ldtr, gdtr.Base));
    VmxWrite(GUEST_TR_BASE, GetSegmentBase(tr, gdtr.Base));
    VmxWrite(GUEST_GDTR_BASE, gdtr.Base);
    VmxWrite(GUEST_IDTR_BASE, idtr.Base);

    UINT64 cr0 = __readcr0();
    UINT64 cr4 = __readcr4();
    VmxWrite(CR0_GUEST_HOST_MASK, 0);
    VmxWrite(CR4_GUEST_HOST_MASK, 1ULL << 13);
    VmxWrite(CR0_READ_SHADOW, cr0);
    VmxWrite(CR4_READ_SHADOW, cr4 & ~(1ULL << 13));

    VmxWrite(GUEST_CR0, cr0);
    VmxWrite(GUEST_CR3, __readcr3());
    VmxWrite(GUEST_CR4, cr4);
    VmxWrite(GUEST_DR7, __readdr(7));
    VmxWrite(GUEST_RFLAGS, __readeflags());
    VmxWrite(GUEST_SYSENTER_CS, __readmsr(MSR_IA32_SYSENTER_CS));
    VmxWrite(GUEST_SYSENTER_ESP, __readmsr(MSR_IA32_SYSENTER_ESP));
    VmxWrite(GUEST_SYSENTER_EIP, __readmsr(MSR_IA32_SYSENTER_EIP));

    VmxWrite(HOST_ES_SELECTOR, 0);
    VmxWrite(HOST_CS_SELECTOR, cs & 0xF8);
    VmxWrite(HOST_SS_SELECTOR, ss & 0xF8);
    VmxWrite(HOST_DS_SELECTOR, 0);
    VmxWrite(HOST_FS_SELECTOR, 0);
    VmxWrite(HOST_GS_SELECTOR, 0);
    VmxWrite(HOST_TR_SELECTOR, tr & 0xF8);

    VmxWrite(HOST_CR0, cr0);
    VmxWrite(HOST_CR3, __readcr3());
    VmxWrite(HOST_CR4, cr4);
    VmxWrite(HOST_FS_BASE, __readmsr(MSR_IA32_FS_BASE));
    VmxWrite(HOST_GS_BASE, __readmsr(MSR_IA32_GS_BASE));
    VmxWrite(HOST_TR_BASE, GetSegmentBase(tr, gdtr.Base));
    VmxWrite(HOST_GDTR_BASE, gdtr.Base);
    VmxWrite(HOST_IDTR_BASE, idtr.Base);
    VmxWrite(HOST_SYSENTER_CS, __readmsr(MSR_IA32_SYSENTER_CS));
    VmxWrite(HOST_SYSENTER_ESP, __readmsr(MSR_IA32_SYSENTER_ESP));
    VmxWrite(HOST_SYSENTER_EIP, __readmsr(MSR_IA32_SYSENTER_EIP));

    UINT64 host_rsp = ((UINT64)vcpu->HostStackVa + HOST_STACK_SIZE - 0x40) & ~0xFULL;
    VmxWrite(HOST_RSP, host_rsp);
    VmxWrite(HOST_RIP, (UINT64)AsmVmExitHandler);
}

static BOOLEAN VirtualizeCurrentCpu(VCPU_DATA* vcpu) {
    UINT32 rev_id = (UINT32)(__readmsr(MSR_IA32_VMX_BASIC) & 0x7FFFFFFFULL);

    PHYSICAL_ADDRESS low = { 0 }, high = { 0 }, boundary = { 0 };
    high.QuadPart = -1;

    vcpu->VmxonVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->VmcsVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->MsrBitmapVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->XssBitmapVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->HostStackVa = ExAllocatePool2(POOL_FLAG_NON_PAGED, HOST_STACK_SIZE, 'vHyT');

    if (!vcpu->VmxonVa || !vcpu->VmcsVa || !vcpu->MsrBitmapVa || !vcpu->XssBitmapVa || !vcpu->HostStackVa) return FALSE;

    RtlZeroMemory(vcpu->VmxonVa, PAGE_SIZE);
    RtlZeroMemory(vcpu->VmcsVa, PAGE_SIZE);
    RtlZeroMemory(vcpu->MsrBitmapVa, PAGE_SIZE);
    RtlZeroMemory(vcpu->XssBitmapVa, PAGE_SIZE);
    *(UINT32*)vcpu->VmxonVa = rev_id;
    *(UINT32*)vcpu->VmcsVa = rev_id;

    vcpu->VmxonPa = MmGetPhysicalAddress(vcpu->VmxonVa).QuadPart;
    vcpu->VmcsPa = MmGetPhysicalAddress(vcpu->VmcsVa).QuadPart;
    vcpu->MsrBitmapPa = MmGetPhysicalAddress(vcpu->MsrBitmapVa).QuadPart;
    vcpu->XssBitmapPa = MmGetPhysicalAddress(vcpu->XssBitmapVa).QuadPart;

    UINT64 cr0 = __readcr0();
    cr0 = (cr0 | __readmsr(MSR_IA32_VMX_CR0_FIXED0)) & __readmsr(MSR_IA32_VMX_CR0_FIXED1);
    __writecr0(cr0);

    UINT64 cr4 = __readcr4() | (1ULL << 13);
    cr4 = (cr4 | __readmsr(MSR_IA32_VMX_CR4_FIXED0)) & __readmsr(MSR_IA32_VMX_CR4_FIXED1);
    __writecr4(cr4);

    if (__vmx_on(&vcpu->VmxonPa) != 0) return FALSE;
    if (__vmx_vmclear(&vcpu->VmcsPa) != 0) {
        __vmx_off();
        return FALSE;
    }
    if (__vmx_vmptrld(&vcpu->VmcsPa) != 0) {
        __vmx_off();
        return FALSE;
    }

    SetupVmcs(vcpu);
    if (!AsmVmxLaunch()) {
        __vmx_off();
        return FALSE;
    }

    vcpu->Virtualized = TRUE;
    return TRUE;
}

static BOOLEAN HandleCrAccess(GUEST_REGS* regs) {
    UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
    if ((cs & 3) != 0) return FALSE;

    UINT64 qual = VmxRead(EXIT_QUALIFICATION);
    UINT32 cr_num = (UINT32)(qual & 0xF);
    UINT32 access_type = (UINT32)((qual >> 4) & 0x3);
    UINT32 reg = (UINT32)((qual >> 8) & 0xF);
    UINT64* gpr = &regs->rax;

    if (access_type == 0) {
        UINT64 val = (reg == 4) ? VmxRead(GUEST_RSP) : gpr[reg];
        if (cr_num == 0) {
            if ((val & 1ULL) == 0 || (val & (1ULL << 31)) == 0) return FALSE;
            UINT64 fixed = (val | __readmsr(MSR_IA32_VMX_CR0_FIXED0)) & __readmsr(MSR_IA32_VMX_CR0_FIXED1);
            VmxWrite(GUEST_CR0, fixed);
            VmxWrite(CR0_READ_SHADOW, val);
        } else if (cr_num == 3) {
            VmxWrite(GUEST_CR3, val & ~(1ULL << 63));
        } else if (cr_num == 4) {
            UINT64 cr4_f1 = __readmsr(MSR_IA32_VMX_CR4_FIXED1) | (1ULL << 13);
            if ((val & ~cr4_f1) != 0 || (val & (1ULL << 5)) == 0) return FALSE;
            UINT64 fixed = (val | __readmsr(MSR_IA32_VMX_CR4_FIXED0)) & __readmsr(MSR_IA32_VMX_CR4_FIXED1);
            VmxWrite(GUEST_CR4, fixed);
            VmxWrite(CR4_READ_SHADOW, val & ~(1ULL << 13));
        } else if (cr_num == 8) {
            if (val > 0xFULL) return FALSE;
            __writecr8(val);
        }
    } else if (access_type == 1) {
        UINT64 val = 0;
        if (cr_num == 0) val = VmxRead(GUEST_CR0);
        else if (cr_num == 3) val = VmxRead(GUEST_CR3);
        else if (cr_num == 4) val = VmxRead(GUEST_CR4);
        else if (cr_num == 8) val = __readcr8();

        if (reg == 4) VmxWrite(GUEST_RSP, val);
        else gpr[reg] = val;
    } else if (access_type == 2) {
        UINT64 cr0 = VmxRead(GUEST_CR0) & ~(1ULL << 3);
        VmxWrite(GUEST_CR0, cr0);
        VmxWrite(CR0_READ_SHADOW, cr0);
    }
    return TRUE;
}

static BOOLEAN SafeRdmsr(ULONG msr, UINT64* out_val) {
    if ((msr >= 0x40000000 && msr <= 0x4000FFFF) || (msr >= 0x480 && msr <= 0x493)) {
        return FALSE;
    }
    __try {
        *out_val = __readmsr(msr);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

static BOOLEAN SafeWrmsr(ULONG msr, UINT64 val) {
    if ((msr >= 0x40000000 && msr <= 0x4000FFFF) || (msr >= 0x480 && msr <= 0x493)) {
        return FALSE;
    }
    __try {
        __writemsr(msr, val);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

static BOOLEAN HandleXsetbv(GUEST_REGS* regs) {
    UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
    if ((cs & 3) != 0) return FALSE;
    if ((UINT32)regs->rcx != 0) return FALSE;

    UINT64 val = ((regs->rdx & 0xFFFFFFFFULL) << 32) | (regs->rax & 0xFFFFFFFFULL);
    int cpu_info[4] = { 0 };
    __cpuidex(cpu_info, 0x0D, 0);
    UINT64 supported_xcr0 = ((UINT64)(UINT32)cpu_info[3] << 32) | (UINT32)cpu_info[0];

    if ((val & ~supported_xcr0) != 0) return FALSE;
    if ((val & 1ULL) == 0) return FALSE;
    if ((val & 4ULL) && !(val & 2ULL)) return FALSE;

    __try {
        _xsetbv(0, val);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

extern "C" BOOLEAN VmExitDispatch(GUEST_REGS* regs) {
    UINT32 reason = (UINT32)(VmxRead(VM_EXIT_REASON) & 0xFFFF);
    UINT64 rip = VmxRead(GUEST_RIP);
    UINT64 len = VmxRead(VM_EXIT_INSTRUCTION_LEN);

    InterlockedIncrement64(&g_ExitCount);
    g_LastExitReason = reason;
    g_LastExitRip = rip;

    if (reason == 10) { // CPUID
        UINT32 leaf = (UINT32)regs->rax;
        if (leaf == HV_CPUID_SIGNATURE_LEAF) {
            regs->rax = (UINT32)g_ExitCount;
            regs->rbx = 0x6E696854; // "Thin"
            regs->rcx = 0x522D5648; // "HV-R"
            regs->rdx = 0x31676E69; // "ing1"
        } else if (leaf == HV_CPUID_TELEMETRY_LEAF) {
            regs->rax = (UINT32)g_FirstUnexpectedReason;
            regs->rbx = (UINT32)g_FirstUnexpectedQual;
            regs->rcx = (UINT32)(g_FirstUnexpectedRip & 0xFFFFFFFFULL);
            regs->rdx = (UINT32)(g_FirstUnexpectedRip >> 32);
        } else {
            int cpu_info[4] = { 0 };
            __cpuidex(cpu_info, (int)regs->rax, (int)regs->rcx);
            regs->rax = (UINT32)cpu_info[0];
            regs->rbx = (UINT32)cpu_info[1];
            regs->rcx = (UINT32)cpu_info[2];
            regs->rdx = (UINT32)cpu_info[3];
        }
        VmxWrite(GUEST_RIP, rip + len);
        return TRUE;
    }

    if (reason == 13) { // INVD
        __wbinvd();
        VmxWrite(GUEST_RIP, rip + len);
        return TRUE;
    }

    if (reason == 18) { // VMCALL
        if (regs->rax == HV_VMCALL_DEVIRTUALIZE) {
            return DevirtualizeCurrentExit(regs, rip + len);
        }
        InjectUd();
        return TRUE;
    }

    if (reason == 28) { // MOV CR
        if (!HandleCrAccess(regs)) {
            InjectGp();
            return TRUE;
        }
        VmxWrite(GUEST_RIP, rip + len);
        return TRUE;
    }

    if (reason == 31) { // RDMSR
        ULONG msr = (ULONG)regs->rcx;
        UINT64 val = 0;
        if (msr == MSR_IA32_FS_BASE) val = VmxRead(GUEST_FS_BASE);
        else if (msr == MSR_IA32_GS_BASE) val = VmxRead(GUEST_GS_BASE);
        else if (!SafeRdmsr(msr, &val)) {
            InjectGp();
            return TRUE;
        }
        regs->rax = (UINT32)(val & 0xFFFFFFFFULL);
        regs->rdx = (UINT32)(val >> 32);
        VmxWrite(GUEST_RIP, rip + len);
        return TRUE;
    }

    if (reason == 32) { // WRMSR
        ULONG msr = (ULONG)regs->rcx;
        UINT64 val = ((regs->rdx & 0xFFFFFFFFULL) << 32) | (regs->rax & 0xFFFFFFFFULL);
        if (msr == MSR_IA32_FS_BASE) VmxWrite(GUEST_FS_BASE, val);
        else if (msr == MSR_IA32_GS_BASE) VmxWrite(GUEST_GS_BASE, val);
        else if (!SafeWrmsr(msr, val)) {
            InjectGp();
            return TRUE;
        }
        VmxWrite(GUEST_RIP, rip + len);
        return TRUE;
    }

    if (reason == 55) { // XSETBV
        if (!HandleXsetbv(regs)) {
            InjectGp();
            return TRUE;
        }
        VmxWrite(GUEST_RIP, rip + len);
        return TRUE;
    }

    if (InterlockedCompareExchange64(&g_FirstUnexpectedReason, (LONG64)reason, -1) == -1) {
        g_FirstUnexpectedQual = VmxRead(EXIT_QUALIFICATION);
        g_FirstUnexpectedRip = rip;
    }
    if (len > 0) {
        VmxWrite(GUEST_RIP, rip + len);
    } else {
        InjectUd();
    }
    return TRUE;
}

static void FreeAllVcpus() {
    if (!g_Vcpus) return;
    for (ULONG i = 0; i < g_CpuCount; i++) {
        if (g_Vcpus[i].Virtualized) {
            PROCESSOR_NUMBER proc_num = { 0 };
            GROUP_AFFINITY aff = { 0 }, old_aff = { 0 };
            KeGetProcessorNumberFromIndex(i, &proc_num);
            aff.Group = proc_num.Group;
            aff.Mask = 1ULL << proc_num.Number;
            KeSetSystemGroupAffinityThread(&aff, &old_aff);
            AsmVmCall(HV_VMCALL_DEVIRTUALIZE);
            KeRevertToUserGroupAffinityThread(&old_aff);
            g_Vcpus[i].Virtualized = FALSE;
        }
        if (g_Vcpus[i].VmxonVa) MmFreeContiguousMemory(g_Vcpus[i].VmxonVa);
        if (g_Vcpus[i].VmcsVa) MmFreeContiguousMemory(g_Vcpus[i].VmcsVa);
        if (g_Vcpus[i].MsrBitmapVa) MmFreeContiguousMemory(g_Vcpus[i].MsrBitmapVa);
        if (g_Vcpus[i].XssBitmapVa) MmFreeContiguousMemory(g_Vcpus[i].XssBitmapVa);
        if (g_Vcpus[i].HostStackVa) ExFreePoolWithTag(g_Vcpus[i].HostStackVa, 'vHyT');
    }
    ExFreePoolWithTag(g_Vcpus, 'vHyT');
    g_Vcpus = nullptr;
}

static void DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    FreeAllVcpus();
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[ThinHypervisor] Unloaded. TotalExits=%lld FirstUnexpected=%lld Qual=0x%llX UnexpRIP=0x%llX LastReason=%llu LastRIP=0x%llX\n",
        g_ExitCount, g_FirstUnexpectedReason, g_FirstUnexpectedQual, g_FirstUnexpectedRip, g_LastExitReason, g_LastExitRip);
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->DriverUnload = DriverUnload;

    if (!IsVmxSupported()) {
        return STATUS_NOT_SUPPORTED;
    }

    g_CpuCount = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    g_Vcpus = (VCPU_DATA*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(VCPU_DATA) * g_CpuCount, 'vHyT');
    if (!g_Vcpus) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_Vcpus, sizeof(VCPU_DATA) * g_CpuCount);

    for (ULONG i = 0; i < g_CpuCount; i++) {
        PROCESSOR_NUMBER proc_num = { 0 };
        GROUP_AFFINITY aff = { 0 }, old_aff = { 0 };
        KeGetProcessorNumberFromIndex(i, &proc_num);
        aff.Group = proc_num.Group;
        aff.Mask = 1ULL << proc_num.Number;
        KeSetSystemGroupAffinityThread(&aff, &old_aff);

        BOOLEAN ok = VirtualizeCurrentCpu(&g_Vcpus[i]);
        KeRevertToUserGroupAffinityThread(&old_aff);

        if (!ok) {
            FreeAllVcpus();
            return STATUS_HV_OPERATION_FAILED;
        }
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[ThinHypervisor] v8 Active on %lu vCPUs.\n", g_CpuCount);
    return STATUS_SUCCESS;
}