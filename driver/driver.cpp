#include "hypervisor.h"

#define IOCTL_THINHV_TELEMETRY      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_THINHV_SELF_READ_TEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define EPT_READ                (1ULL << 0)
#define EPT_WRITE               (1ULL << 1)
#define EPT_EXECUTE             (1ULL << 2)
#define EPT_RWX                 (EPT_READ | EPT_WRITE | EPT_EXECUTE)
#define EPT_LARGE_PAGE          (1ULL << 7)
#define EPT_MEMTYPE_SHIFT       3

#define EPT_PD_COUNT            512
#define EPT_DYN_POOL_PAGES      128
#define MAX_CLOAKED_PAGES       64

#pragma pack(push, 1)
typedef struct _THV_DOS_HEADER {
    UINT16 e_magic;
    UINT8  pad[58];
    INT32  e_lfanew;
} THV_DOS_HEADER;

typedef struct _THV_FILE_HEADER {
    UINT16 Machine;
    UINT16 NumberOfSections;
    UINT32 TimeDateStamp;
    UINT32 PointerToSymbolTable;
    UINT32 NumberOfSymbols;
    UINT16 SizeOfOptionalHeader;
    UINT16 Characteristics;
} THV_FILE_HEADER;

typedef struct _THV_NT_HEADERS64 {
    UINT32 Signature;
    THV_FILE_HEADER FileHeader;
} THV_NT_HEADERS64;

typedef struct _THV_SECTION_HEADER {
    UINT8  Name[8];
    UINT32 VirtualSize;
    UINT32 VirtualAddress;
    UINT32 SizeOfRawData;
    UINT32 PointerToRawData;
    UINT32 PointerToRelocations;
    UINT32 PointerToLinenumbers;
    UINT16 NumberOfRelocations;
    UINT16 NumberOfLinenumbers;
    UINT32 Characteristics;
} THV_SECTION_HEADER;
#pragma pack(pop)

typedef struct _MTRR_RANGE {
    UINT64 Base;
    UINT64 Mask;
    UINT8  Type;
    BOOLEAN Valid;
} MTRR_RANGE;

typedef struct _EPT_STATE {
    UINT64* Pml4Va;
    UINT64  Pml4Pa;
    UINT64* PdptVa;
    UINT64  PdptPa;
    UINT64* PdPoolVa;
    UINT64  PdPoolPa;
    UINT64* PtLow2MbVa;
    UINT64  PtLow2MbPa;
    UINT64* DynPoolVa;
    UINT64  DynPoolPa;
    PVOID   ZeroPageVa;
    UINT64  ZeroPagePa;
    volatile LONG DynPoolNext;
    KSPIN_LOCK DynLock;
    UINT64  MaxPhysMask;
    UINT64  Eptp;
    UINT64  EptMemTypeBits;
    BOOLEAN Active;
    BOOLEAN ExecuteOnlySupported;
    UINT32  CloakedCount;
    UINT64  CloakedPagePas[MAX_CLOAKED_PAGES];
} EPT_STATE;

#pragma pack(push, 1)
typedef struct _HV_TELEMETRY_DATA {
    LONG64 ExitCount;
    LONG64 EptViolations;
    LONG64 UnexpectedReason;
    UINT64 UnexpectedQual;
    UINT64 UnexpectedRip;
    UINT64 Eptp;
    UINT32 EptActive;
    UINT32 VirtualizedCpus;
    UINT32 TotalCpus;
    UINT32 VmResumeError;
    UINT32 CloakedPages;
    UINT32 CloakReadBlocks;
    UINT32 TscCompensatedCount;
    UINT32 StealthFlags;
} HV_TELEMETRY_DATA;
#pragma pack(pop)

static VCPU_DATA* g_Vcpus = nullptr;
static ULONG g_CpuCount = 0;
static UINT64 g_SupportedXcr0 = 0;
static UINT64 g_SystemCr3 = 0;
static EPT_STATE g_Ept = { 0 };

static volatile LONG64 g_ExitCount = 0;
static volatile LONG64 g_EptViolations = 0;
static volatile LONG g_CloakReadBlocks = 0;
static volatile LONG g_TscCompensatedCount = 0;
static HV_TELEMETRY_DATA g_Telemetry = { 0 };

static UINT64 VmxRead(ULONG field) {
    size_t val = 0;
    __vmx_vmread(field, &val);
    return val;
}

static void VmxWrite(ULONG field, UINT64 val) {
    __vmx_vmwrite(field, val);
}

static void AdvanceGuestRip(UINT64 rip, UINT64 len) {
    UINT64 intr_state = VmxRead(GUEST_INTERRUPTIBILITY_INFO);
    if (intr_state & 0x3ULL) {
        VmxWrite(GUEST_INTERRUPTIBILITY_INFO, intr_state & ~0x3ULL);
    }
    VmxWrite(GUEST_RIP, rip + len);
}

static void InjectGp() {
    VmxWrite(VM_ENTRY_INTR_INFO_FIELD, 0x80000B0DULL);
    VmxWrite(VM_ENTRY_EXCEPTION_ERROR_CODE, 0);
}

static void InjectUd() {
    VmxWrite(VM_ENTRY_INTR_INFO_FIELD, 0x80000306ULL);
}

static BOOLEAN DevirtualizeCurrentExit(GUEST_REGS* regs, UINT64 target_rip) {
    ULONG idx = KeGetCurrentProcessorNumberEx(nullptr);
    if (g_Vcpus && idx < g_CpuCount) {
        g_Vcpus[idx].Virtualized = FALSE;
    }
    regs->rip = target_rip;
    regs->rsp = VmxRead(GUEST_RSP);
    regs->rflags = VmxRead(GUEST_RFLAGS);
    return FALSE;
}

extern "C" void OnVmResumeFailed(GUEST_REGS* regs) {
    ULONG idx = KeGetCurrentProcessorNumberEx(nullptr);
    if (g_Vcpus && idx < g_CpuCount) {
        g_Vcpus[idx].Virtualized = FALSE;
    }
    g_Telemetry.VmResumeError = (UINT32)VmxRead(VM_INSTRUCTION_ERROR);
    regs->rip = VmxRead(GUEST_RIP);
    regs->rsp = VmxRead(GUEST_RSP);
    regs->rflags = VmxRead(GUEST_RFLAGS);
}

static UINT8 SanitizeEptMemType(UINT8 type) {
    if (type == 0 || type == 1 || type == 4 || type == 5 || type == 6) {
        return type;
    }
    return 0;
}

static UINT8 GetFixedMtrrTypeForLow1Mb(UINT64 phys_addr) {
    UINT32 msr_id = 0;
    UINT64 offset = 0;
    UINT64 step = 0;

    if (phys_addr < 0x80000ULL) {
        msr_id = MSR_IA32_MTRR_FIX64K_00000;
        offset = phys_addr;
        step = 0x10000ULL;
    } else if (phys_addr < 0xA0000ULL) {
        msr_id = MSR_IA32_MTRR_FIX16K_80000;
        offset = phys_addr - 0x80000ULL;
        step = 0x4000ULL;
    } else if (phys_addr < 0xC0000ULL) {
        msr_id = MSR_IA32_MTRR_FIX16K_A0000;
        offset = phys_addr - 0xA0000ULL;
        step = 0x4000ULL;
    } else {
        UINT64 rel = phys_addr - 0xC0000ULL;
        msr_id = MSR_IA32_MTRR_FIX4K_C0000 + (UINT32)(rel / 0x8000ULL);
        offset = rel % 0x8000ULL;
        step = 0x1000ULL;
    }

    UINT64 msr_val = __readmsr(msr_id);
    UINT32 byte_idx = (UINT32)(offset / step);
    return SanitizeEptMemType((UINT8)((msr_val >> (byte_idx * 8)) & 0xFF));
}

static UINT8 ResolveMtrrTypeForPage(UINT64 phys_addr, const MTRR_RANGE* ranges, UINT32 range_count, UINT8 default_type, BOOLEAN mtrr_enabled, BOOLEAN fixed_enabled) {
    if (!mtrr_enabled) return 0;
    if (phys_addr < 0x100000ULL && fixed_enabled) {
        return GetFixedMtrrTypeForLow1Mb(phys_addr);
    }

    UINT8 resolved = 0xFF;
    for (UINT32 i = 0; i < range_count; i++) {
        if (!ranges[i].Valid) continue;
        if ((phys_addr & ranges[i].Mask) == (ranges[i].Base & ranges[i].Mask)) {
            if (ranges[i].Type == 0) return 0;
            if (resolved == 0xFF || ranges[i].Type == 4) {
                resolved = ranges[i].Type;
            }
        }
    }
    return SanitizeEptMemType((resolved != 0xFF) ? resolved : default_type);
}

static void FreeEpt() {
    if (g_Ept.ZeroPageVa) {
        MmFreeContiguousMemory(g_Ept.ZeroPageVa);
        g_Ept.ZeroPageVa = nullptr;
    }
    if (g_Ept.DynPoolVa) {
        MmFreeContiguousMemory(g_Ept.DynPoolVa);
        g_Ept.DynPoolVa = nullptr;
    }
    if (g_Ept.PtLow2MbVa) {
        MmFreeContiguousMemory(g_Ept.PtLow2MbVa);
        g_Ept.PtLow2MbVa = nullptr;
    }
    if (g_Ept.PdPoolVa) {
        MmFreeContiguousMemory(g_Ept.PdPoolVa);
        g_Ept.PdPoolVa = nullptr;
    }
    if (g_Ept.PdptVa) {
        MmFreeContiguousMemory(g_Ept.PdptVa);
        g_Ept.PdptVa = nullptr;
    }
    if (g_Ept.Pml4Va) {
        MmFreeContiguousMemory(g_Ept.Pml4Va);
        g_Ept.Pml4Va = nullptr;
    }
    g_Ept.Active = FALSE;
    g_Ept.Eptp = 0;
}

static BOOLEAN InitializeIdentityEpt() {
    UINT64 ept_cap = __readmsr(MSR_IA32_VMX_EPT_VPID_CAP);
    if ((ept_cap & (1ULL << 6)) == 0 || (ept_cap & (1ULL << 16)) == 0) {
        return FALSE;
    }
    g_Ept.ExecuteOnlySupported = (ept_cap & 1ULL) != 0;

    int ext_info[4] = { 0 };
    __cpuid(ext_info, 0x80000008);
    UINT32 max_phys_bits = (UINT32)(ext_info[0] & 0xFF);
    if (max_phys_bits < 36 || max_phys_bits > 52) max_phys_bits = 39;
    g_Ept.MaxPhysMask = ((1ULL << max_phys_bits) - 1ULL) & ~0xFFFULL;

    PHYSICAL_ADDRESS low = { 0 }, high = { 0 }, boundary = { 0 };
    high.QuadPart = -1;

    g_Ept.Pml4Va = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    g_Ept.PdptVa = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    g_Ept.PdPoolVa = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE * EPT_PD_COUNT, low, high, boundary, MmCached);
    g_Ept.PtLow2MbVa = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    g_Ept.DynPoolVa = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE * EPT_DYN_POOL_PAGES, low, high, boundary, MmCached);
    g_Ept.ZeroPageVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);

    if (!g_Ept.Pml4Va || !g_Ept.PdptVa || !g_Ept.PdPoolVa || !g_Ept.PtLow2MbVa || !g_Ept.DynPoolVa || !g_Ept.ZeroPageVa) {
        FreeEpt();
        return FALSE;
    }

    RtlZeroMemory(g_Ept.Pml4Va, PAGE_SIZE);
    RtlZeroMemory(g_Ept.PdptVa, PAGE_SIZE);
    RtlZeroMemory(g_Ept.PdPoolVa, PAGE_SIZE * EPT_PD_COUNT);
    RtlZeroMemory(g_Ept.PtLow2MbVa, PAGE_SIZE);
    RtlZeroMemory(g_Ept.DynPoolVa, PAGE_SIZE * EPT_DYN_POOL_PAGES);
    RtlZeroMemory(g_Ept.ZeroPageVa, PAGE_SIZE);

    KeInitializeSpinLock(&g_Ept.DynLock);
    g_Ept.DynPoolNext = 0;
    g_Ept.CloakedCount = 0;

    g_Ept.Pml4Pa = MmGetPhysicalAddress(g_Ept.Pml4Va).QuadPart;
    g_Ept.PdptPa = MmGetPhysicalAddress(g_Ept.PdptVa).QuadPart;
    g_Ept.PdPoolPa = MmGetPhysicalAddress(g_Ept.PdPoolVa).QuadPart;
    g_Ept.PtLow2MbPa = MmGetPhysicalAddress(g_Ept.PtLow2MbVa).QuadPart;
    g_Ept.DynPoolPa = MmGetPhysicalAddress(g_Ept.DynPoolVa).QuadPart;
    g_Ept.ZeroPagePa = MmGetPhysicalAddress(g_Ept.ZeroPageVa).QuadPart;

    UINT64 mtrr_cap = __readmsr(MSR_IA32_MTRRCAP);
    UINT32 var_count = (UINT32)(mtrr_cap & 0xFF);
    if (var_count > 32) var_count = 32;

    UINT64 def_type_msr = __readmsr(MSR_IA32_MTRR_DEF_TYPE);
    UINT8 default_type = (UINT8)(def_type_msr & 0xFF);
    BOOLEAN mtrr_enabled = (def_type_msr & (1ULL << 11)) != 0;
    BOOLEAN fixed_enabled = (def_type_msr & (1ULL << 10)) != 0;

    MTRR_RANGE ranges[32] = { 0 };
    for (UINT32 i = 0; i < var_count; i++) {
        UINT64 phys_base = __readmsr(MSR_IA32_MTRR_PHYSBASE0 + i * 2);
        UINT64 phys_mask = __readmsr(MSR_IA32_MTRR_PHYSMASK0 + i * 2);
        ranges[i].Base = phys_base & g_Ept.MaxPhysMask;
        ranges[i].Mask = phys_mask & g_Ept.MaxPhysMask;
        ranges[i].Type = (UINT8)(phys_base & 0xFF);
        ranges[i].Valid = (phys_mask & (1ULL << 11)) != 0;
    }

    g_Ept.Pml4Va[0] = (g_Ept.PdptPa & g_Ept.MaxPhysMask) | EPT_RWX;

    for (UINT32 p = 0; p < 512; p++) {
        UINT64 gpa = (UINT64)p * PAGE_SIZE;
        UINT8 mem_type = ResolveMtrrTypeForPage(gpa, ranges, var_count, default_type, mtrr_enabled, fixed_enabled);
        g_Ept.PtLow2MbVa[p] = (gpa & g_Ept.MaxPhysMask) | ((UINT64)mem_type << EPT_MEMTYPE_SHIFT) | EPT_RWX;
    }

    for (UINT32 gb = 0; gb < EPT_PD_COUNT; gb++) {
        UINT64 pd_pa = g_Ept.PdPoolPa + ((UINT64)gb * PAGE_SIZE);
        UINT64* pd_va = (UINT64*)((UINT8*)g_Ept.PdPoolVa + ((UINT64)gb * PAGE_SIZE));
        g_Ept.PdptVa[gb] = (pd_pa & g_Ept.MaxPhysMask) | EPT_RWX;

        for (UINT32 mb2 = 0; mb2 < 512; mb2++) {
            if (gb == 0 && mb2 == 0) {
                pd_va[0] = (g_Ept.PtLow2MbPa & g_Ept.MaxPhysMask) | EPT_RWX;
                continue;
            }
            UINT64 gpa = ((UINT64)gb << 30) | ((UINT64)mb2 << 21);
            UINT8 mem_type = ResolveMtrrTypeForPage(gpa, ranges, var_count, default_type, mtrr_enabled, fixed_enabled);
            pd_va[mb2] = (gpa & g_Ept.MaxPhysMask) | ((UINT64)mem_type << EPT_MEMTYPE_SHIFT) | EPT_LARGE_PAGE | EPT_RWX;
        }
    }

    g_Ept.EptMemTypeBits = (ept_cap & (1ULL << 14)) ? 6ULL : 0ULL;
    g_Ept.Eptp = (g_Ept.Pml4Pa & g_Ept.MaxPhysMask) | (3ULL << 3) | g_Ept.EptMemTypeBits;
    g_Ept.Active = TRUE;
    return TRUE;
}

static void CollectDriverCodePages(PVOID driver_base) {
    if (!g_Ept.Active || !g_Ept.ExecuteOnlySupported || !driver_base) return;

    THV_DOS_HEADER* dos = (THV_DOS_HEADER*)driver_base;
    if (dos->e_magic != 0x5A4D) return;

    THV_NT_HEADERS64* nt = (THV_NT_HEADERS64*)((UINT8*)driver_base + dos->e_lfanew);
    if (nt->Signature != 0x00004550) return;

    THV_SECTION_HEADER* sec = (THV_SECTION_HEADER*)((UINT8*)&nt->FileHeader + sizeof(THV_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);
    for (UINT16 s = 0; s < nt->FileHeader.NumberOfSections; s++) {
        UINT32 ch = sec[s].Characteristics;
        BOOLEAN is_exec = (ch & 0x20000000U) != 0;
        BOOLEAN is_write = (ch & 0x80000000U) != 0;
        BOOLEAN is_disc = (ch & 0x02000000U) != 0;
        if (!is_exec || is_write || is_disc) continue;

        UINT8* sec_start = (UINT8*)driver_base + sec[s].VirtualAddress;
        UINT32 sec_size = sec[s].VirtualSize;
        for (UINT32 off = 0; off < sec_size; off += PAGE_SIZE) {
            if (g_Ept.CloakedCount >= MAX_CLOAKED_PAGES) break;
            UINT64 pa = MmGetPhysicalAddress(sec_start + off).QuadPart & ~0xFFFULL;
            if (!pa) continue;
            g_Ept.CloakedPagePas[g_Ept.CloakedCount++] = pa;
        }
    }
}

static BOOLEAN IsCloakedCodePage(UINT64 gpa) {
    UINT64 page_pa = gpa & ~0xFFFULL;
    for (UINT32 i = 0; i < g_Ept.CloakedCount; i++) {
        if (g_Ept.CloakedPagePas[i] == page_pa) {
            return TRUE;
        }
    }
    return FALSE;
}

static UINT64* GetOrSplitVcpu4KbPte(VCPU_DATA* vcpu, UINT64 gpa) {
    UINT64 aligned_4kb = gpa & ~0xFFFULL;
    UINT32 pml4_idx = (UINT32)((aligned_4kb >> 39) & 0x1FF);
    UINT32 pdpt_idx = (UINT32)((aligned_4kb >> 30) & 0x1FF);
    UINT32 pd_idx   = (UINT32)((aligned_4kb >> 21) & 0x1FF);
    UINT32 pt_idx   = (UINT32)((aligned_4kb >> 12) & 0x1FF);

    if (pml4_idx != 0 || !vcpu->EptPdptVa) return nullptr;

    UINT64 pdpte = vcpu->EptPdptVa[pdpt_idx];
    UINT64 pd_pa = pdpte & g_Ept.MaxPhysMask;
    UINT64* pd_va = nullptr;

    if (pd_pa >= vcpu->EptPrivPoolPa && pd_pa < vcpu->EptPrivPoolPa + PAGE_SIZE * VCPU_PRIV_EPT_PAGES) {
        pd_va = (UINT64*)((UINT8*)vcpu->EptPrivPoolVa + (pd_pa - vcpu->EptPrivPoolPa));
    } else {
        if (vcpu->EptPrivNext >= VCPU_PRIV_EPT_PAGES) return nullptr;
        UINT32 slot = vcpu->EptPrivNext++;
        UINT64 new_pd_pa = vcpu->EptPrivPoolPa + ((UINT64)slot * PAGE_SIZE);
        UINT64* new_pd_va = (UINT64*)((UINT8*)vcpu->EptPrivPoolVa + ((UINT64)slot * PAGE_SIZE));
        UINT64* shared_pd_va = (UINT64*)((UINT8*)g_Ept.PdPoolVa + ((UINT64)pdpt_idx * PAGE_SIZE));
        RtlCopyMemory(new_pd_va, shared_pd_va, PAGE_SIZE);
        vcpu->EptPdptVa[pdpt_idx] = (new_pd_pa & g_Ept.MaxPhysMask) | EPT_RWX;
        pd_va = new_pd_va;
    }

    UINT64 pde = pd_va[pd_idx];
    if ((pde & EPT_LARGE_PAGE) == 0) {
        UINT64 pt_pa = pde & g_Ept.MaxPhysMask;
        if (pt_pa >= vcpu->EptPrivPoolPa && pt_pa < vcpu->EptPrivPoolPa + PAGE_SIZE * VCPU_PRIV_EPT_PAGES) {
            UINT64* pt_va = (UINT64*)((UINT8*)vcpu->EptPrivPoolVa + (pt_pa - vcpu->EptPrivPoolPa));
            return &pt_va[pt_idx];
        }
        return nullptr;
    }

    if (vcpu->EptPrivNext >= VCPU_PRIV_EPT_PAGES) return nullptr;
    UINT32 slot = vcpu->EptPrivNext++;
    UINT64 pt_pa = vcpu->EptPrivPoolPa + ((UINT64)slot * PAGE_SIZE);
    UINT64* pt_va = (UINT64*)((UINT8*)vcpu->EptPrivPoolVa + ((UINT64)slot * PAGE_SIZE));
    UINT64 base_2mb = aligned_4kb & ~0x1FFFFFULL;
    UINT64 mem_type_bits = pde & (0x7ULL << EPT_MEMTYPE_SHIFT);

    for (UINT32 i = 0; i < 512; i++) {
        UINT64 page_pa = base_2mb + ((UINT64)i * PAGE_SIZE);
        pt_va[i] = (page_pa & g_Ept.MaxPhysMask) | mem_type_bits | EPT_RWX;
    }

    pd_va[pd_idx] = (pt_pa & g_Ept.MaxPhysMask) | EPT_RWX;
    return &pt_va[pt_idx];
}

static BOOLEAN InitializeVcpuEpt(VCPU_DATA* vcpu) {
    PHYSICAL_ADDRESS low = { 0 }, high = { 0 }, boundary = { 0 };
    high.QuadPart = -1;

    vcpu->EptPml4Va = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->EptPdptVa = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->EptPrivPoolVa = (UINT64*)MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE * VCPU_PRIV_EPT_PAGES, low, high, boundary, MmCached);

    if (!vcpu->EptPml4Va || !vcpu->EptPdptVa || !vcpu->EptPrivPoolVa) return FALSE;

    RtlZeroMemory(vcpu->EptPml4Va, PAGE_SIZE);
    RtlZeroMemory(vcpu->EptPdptVa, PAGE_SIZE);
    RtlZeroMemory(vcpu->EptPrivPoolVa, PAGE_SIZE * VCPU_PRIV_EPT_PAGES);

    vcpu->EptPml4Pa = MmGetPhysicalAddress(vcpu->EptPml4Va).QuadPart;
    vcpu->EptPdptPa = MmGetPhysicalAddress(vcpu->EptPdptVa).QuadPart;
    vcpu->EptPrivPoolPa = MmGetPhysicalAddress(vcpu->EptPrivPoolVa).QuadPart;
    vcpu->EptPrivNext = 0;

    vcpu->EptPml4Va[0] = (vcpu->EptPdptPa & g_Ept.MaxPhysMask) | EPT_RWX;
    RtlCopyMemory(vcpu->EptPdptVa, g_Ept.PdptVa, PAGE_SIZE);

    for (UINT32 i = 0; i < g_Ept.CloakedCount; i++) {
        UINT64 pa = g_Ept.CloakedPagePas[i];
        UINT64* pte = GetOrSplitVcpu4KbPte(vcpu, pa);
        if (pte) {
            UINT64 mem_type_bits = *pte & (0x7ULL << EPT_MEMTYPE_SHIFT);
            *pte = (pa & g_Ept.MaxPhysMask) | mem_type_bits | EPT_EXECUTE;
        }
    }

    vcpu->VcpuEptp = (vcpu->EptPml4Pa & g_Ept.MaxPhysMask) | (3ULL << 3) | g_Ept.EptMemTypeBits;
    return TRUE;
}

static BOOLEAN MapHighMmio2MbPage(VCPU_DATA* vcpu, UINT64 gpa) {
    if (!g_Ept.Active || !g_Ept.DynPoolVa) return FALSE;
    if ((gpa & ~g_Ept.MaxPhysMask) != 0) return FALSE;

    UINT64 aligned_2mb = gpa & ~0x1FFFFFULL;
    UINT32 pml4_idx = (UINT32)((aligned_2mb >> 39) & 0x1FF);
    UINT32 pdpt_idx = (UINT32)((aligned_2mb >> 30) & 0x1FF);
    UINT32 pd_idx   = (UINT32)((aligned_2mb >> 21) & 0x1FF);

    KIRQL old_irql;
    KeAcquireSpinLock(&g_Ept.DynLock, &old_irql);

    UINT64* pdpt_va = nullptr;
    if (pml4_idx == 0) {
        pdpt_va = g_Ept.PdptVa;
    } else if ((g_Ept.Pml4Va[pml4_idx] & EPT_RWX) == 0) {
        LONG slot = g_Ept.DynPoolNext;
        if (slot >= EPT_DYN_POOL_PAGES) {
            KeReleaseSpinLock(&g_Ept.DynLock, old_irql);
            return FALSE;
        }
        g_Ept.DynPoolNext = slot + 1;
        UINT64 pa = g_Ept.DynPoolPa + ((UINT64)slot * PAGE_SIZE);
        UINT64 entry = (pa & g_Ept.MaxPhysMask) | EPT_RWX;
        g_Ept.Pml4Va[pml4_idx] = entry;
        if (g_Vcpus) {
            for (ULONG c = 0; c < g_CpuCount; c++) {
                if (g_Vcpus[c].EptPml4Va) g_Vcpus[c].EptPml4Va[pml4_idx] = entry;
            }
        }
        pdpt_va = (UINT64*)((UINT8*)g_Ept.DynPoolVa + ((UINT64)slot * PAGE_SIZE));
    } else {
        UINT64 pdpt_pa = g_Ept.Pml4Va[pml4_idx] & g_Ept.MaxPhysMask;
        pdpt_va = (UINT64*)((UINT8*)g_Ept.DynPoolVa + (pdpt_pa - g_Ept.DynPoolPa));
    }

    UINT64* pd_va = nullptr;
    if (pml4_idx == 0) {
        pd_va = (UINT64*)((UINT8*)g_Ept.PdPoolVa + ((UINT64)pdpt_idx * PAGE_SIZE));
    } else if ((pdpt_va[pdpt_idx] & EPT_RWX) == 0) {
        LONG slot = g_Ept.DynPoolNext;
        if (slot >= EPT_DYN_POOL_PAGES) {
            KeReleaseSpinLock(&g_Ept.DynLock, old_irql);
            return FALSE;
        }
        g_Ept.DynPoolNext = slot + 1;
        UINT64 pa = g_Ept.DynPoolPa + ((UINT64)slot * PAGE_SIZE);
        pdpt_va[pdpt_idx] = (pa & g_Ept.MaxPhysMask) | EPT_RWX;
        pd_va = (UINT64*)((UINT8*)g_Ept.DynPoolVa + ((UINT64)slot * PAGE_SIZE));
    } else {
        UINT64 pd_pa = pdpt_va[pdpt_idx] & g_Ept.MaxPhysMask;
        pd_va = (UINT64*)((UINT8*)g_Ept.DynPoolVa + (pd_pa - g_Ept.DynPoolPa));
    }

    if ((pd_va[pd_idx] & EPT_RWX) == 0) {
        pd_va[pd_idx] = (aligned_2mb & g_Ept.MaxPhysMask) | EPT_LARGE_PAGE | EPT_RWX;
    }

    KeReleaseSpinLock(&g_Ept.DynLock, old_irql);

    INVEPT_DESCRIPTOR desc = { vcpu ? vcpu->VcpuEptp : g_Ept.Eptp, 0 };
    AsmInvept(1, &desc);
    return TRUE;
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

static void SetupVmcs(VCPU_DATA* vcpu, ULONG cpu_index) {
    UINT64 basic = __readmsr(MSR_IA32_VMX_BASIC);
    BOOLEAN use_true = ((basic >> 55) & 1) != 0;

    UINT32 pin_ctl = AdjustControls(0, use_true ? MSR_IA32_VMX_TRUE_PINBASED : MSR_IA32_VMX_PINBASED_CTLS);
    UINT32 proc_ctl = AdjustControls((1U << 3) | (1U << 28) | (1U << 31), use_true ? MSR_IA32_VMX_TRUE_PROCBASED : MSR_IA32_VMX_PROCBASED_CTLS);
    UINT32 desired_proc2 = (1U << 1) | (1U << 3) | (1U << 12) | (1U << 20);
    UINT32 proc_ctl2 = AdjustControls(desired_proc2, MSR_IA32_VMX_PROCBASED_CTLS2);
    UINT32 exit_ctl = AdjustControls((1U << 9) | (1U << 15), use_true ? MSR_IA32_VMX_TRUE_EXIT : MSR_IA32_VMX_EXIT_CTLS);
    UINT32 entry_ctl = AdjustControls(1U << 9, use_true ? MSR_IA32_VMX_TRUE_ENTRY : MSR_IA32_VMX_ENTRY_CTLS);

    VmxWrite(PIN_BASED_VM_EXEC_CTRL, pin_ctl);
    VmxWrite(CPU_BASED_VM_EXEC_CTRL, proc_ctl);
    VmxWrite(SECONDARY_VM_EXEC_CTRL, proc_ctl2);
    VmxWrite(VM_EXIT_CONTROLS, exit_ctl);
    VmxWrite(VM_ENTRY_CONTROLS, entry_ctl);
    VmxWrite(MSR_BITMAP, vcpu->MsrBitmapPa);
    VmxWrite(XSS_EXITING_BITMAP, vcpu->XssBitmapPa);
    VmxWrite(TSC_OFFSET, 0);
    VmxWrite(EPT_POINTER, vcpu->VcpuEptp);
    VmxWrite(VMCS_LINK_POINTER, ~0ULL);

    if (proc_ctl2 & (1U << 5)) {
        VmxWrite(VIRTUAL_PROCESSOR_ID, (UINT16)(cpu_index + 1));
    }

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
    VmxWrite(HOST_CR3, g_SystemCr3);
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

static BOOLEAN VirtualizeCurrentCpu(VCPU_DATA* vcpu, ULONG cpu_index) {
    UINT32 rev_id = (UINT32)(__readmsr(MSR_IA32_VMX_BASIC) & 0x7FFFFFFFULL);

    PHYSICAL_ADDRESS low = { 0 }, high = { 0 }, boundary = { 0 };
    high.QuadPart = -1;

    vcpu->VmxonVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->VmcsVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->MsrBitmapVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->XssBitmapVa = MmAllocateContiguousMemorySpecifyCache(PAGE_SIZE, low, high, boundary, MmCached);
    vcpu->HostStackVa = ExAllocatePool2(POOL_FLAG_NON_PAGED, HOST_STACK_SIZE, 'vHyT');

    if (!vcpu->VmxonVa || !vcpu->VmcsVa || !vcpu->MsrBitmapVa || !vcpu->XssBitmapVa || !vcpu->HostStackVa) return FALSE;
    if (!InitializeVcpuEpt(vcpu)) return FALSE;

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

    KIRQL old_irql;
    KeRaiseIrql(DISPATCH_LEVEL, &old_irql);

    UINT64 cr0 = __readcr0();
    cr0 = (cr0 | __readmsr(MSR_IA32_VMX_CR0_FIXED0)) & __readmsr(MSR_IA32_VMX_CR0_FIXED1);
    __writecr0(cr0);

    UINT64 cr4 = __readcr4() | (1ULL << 13);
    cr4 = (cr4 | __readmsr(MSR_IA32_VMX_CR4_FIXED0)) & __readmsr(MSR_IA32_VMX_CR4_FIXED1);
    __writecr4(cr4);

    if (__vmx_on(&vcpu->VmxonPa) != 0) {
        KeLowerIrql(old_irql);
        return FALSE;
    }
    if (__vmx_vmclear(&vcpu->VmcsPa) != 0) {
        __vmx_off();
        KeLowerIrql(old_irql);
        return FALSE;
    }
    if (__vmx_vmptrld(&vcpu->VmcsPa) != 0) {
        __vmx_off();
        KeLowerIrql(old_irql);
        return FALSE;
    }

    SetupVmcs(vcpu, cpu_index);

    INVEPT_DESCRIPTOR desc = { vcpu->VcpuEptp, 0 };
    AsmInvept(1, &desc);

    if (!AsmVmxLaunch()) {
        __vmx_off();
        KeLowerIrql(old_irql);
        return FALSE;
    }

    vcpu->Virtualized = TRUE;
    KeLowerIrql(old_irql);
    return TRUE;
}

static void HandleCrAccess(GUEST_REGS* regs) {
    UINT64 qual = VmxRead(EXIT_QUALIFICATION);
    UINT32 cr_num = (UINT32)(qual & 0xF);
    UINT32 access_type = (UINT32)((qual >> 4) & 0x3);
    UINT32 reg = (UINT32)((qual >> 8) & 0xF);
    UINT64* gpr = &regs->rax;

    if (access_type == 0) {
        UINT64 val = (reg == 4) ? VmxRead(GUEST_RSP) : gpr[reg];
        if (cr_num == 0) {
            UINT64 fixed = (val | __readmsr(MSR_IA32_VMX_CR0_FIXED0)) & __readmsr(MSR_IA32_VMX_CR0_FIXED1);
            VmxWrite(GUEST_CR0, fixed);
            VmxWrite(CR0_READ_SHADOW, val);
        } else if (cr_num == 3) {
            VmxWrite(GUEST_CR3, val & ~(1ULL << 63));
        } else if (cr_num == 4) {
            UINT64 fixed = (val | __readmsr(MSR_IA32_VMX_CR4_FIXED0)) & __readmsr(MSR_IA32_VMX_CR4_FIXED1);
            VmxWrite(GUEST_CR4, fixed);
            VmxWrite(CR4_READ_SHADOW, val & ~(1ULL << 13));
        } else if (cr_num == 8) {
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
}

static void HandleDrAccess(GUEST_REGS* regs) {
    UINT64 qual = VmxRead(EXIT_QUALIFICATION);
    UINT32 dr_num = (UINT32)(qual & 0x7);
    UINT32 dir = (UINT32)((qual >> 4) & 0x1);
    UINT32 reg = (UINT32)((qual >> 8) & 0xF);
    UINT64* gpr = &regs->rax;

    if (dir == 0) {
        UINT64 val = (reg == 4) ? VmxRead(GUEST_RSP) : gpr[reg];
        switch (dr_num) {
            case 0: __writedr(0, val); break;
            case 1: __writedr(1, val); break;
            case 2: __writedr(2, val); break;
            case 3: __writedr(3, val); break;
            case 6: __writedr(6, val & 0xFFFFFFFFULL); break;
            case 7: VmxWrite(GUEST_DR7, val & 0xFFFFFFFFULL); break;
        }
    } else {
        UINT64 val = 0;
        switch (dr_num) {
            case 0: val = __readdr(0); break;
            case 1: val = __readdr(1); break;
            case 2: val = __readdr(2); break;
            case 3: val = __readdr(3); break;
            case 6: val = __readdr(6); break;
            case 7: val = VmxRead(GUEST_DR7); break;
        }
        if (reg == 4) VmxWrite(GUEST_RSP, val);
        else gpr[reg] = val;
    }
}

static void HandleIoInstruction(GUEST_REGS* regs) {
    UINT64 qual = VmxRead(EXIT_QUALIFICATION);
    UINT32 size = (UINT32)(qual & 0x7);
    UINT32 dir = (UINT32)((qual >> 3) & 0x1);
    UINT32 is_str = (UINT32)((qual >> 4) & 0x1);
    UINT32 is_rep = (UINT32)((qual >> 5) & 0x1);
    UINT16 port = (UINT16)((qual >> 16) & 0xFFFF);

    if (is_str) {
        UINT32 count = is_rep ? (UINT32)regs->rcx : 1;
        if (count > 0) {
            UINT64 step = (size == 0) ? 1 : ((size == 1) ? 2 : 4);
            BOOLEAN df = (VmxRead(GUEST_RFLAGS) & (1ULL << 10)) != 0;
            if (dir == 1) {
                if (size == 0) __inbytestring(port, (PUCHAR)regs->rdi, count);
                else if (size == 1) __inwordstring(port, (PUSHORT)regs->rdi, count);
                else __indwordstring(port, (PULONG)regs->rdi, count);
                regs->rdi = df ? (regs->rdi - count * step) : (regs->rdi + count * step);
            } else {
                if (size == 0) __outbytestring(port, (PUCHAR)regs->rsi, count);
                else if (size == 1) __outwordstring(port, (PUSHORT)regs->rsi, count);
                else __outdwordstring(port, (PULONG)regs->rsi, count);
                regs->rsi = df ? (regs->rsi - count * step) : (regs->rsi + count * step);
            }
            if (is_rep) regs->rcx = 0;
        }
        return;
    }

    if (dir == 1) {
        if (size == 0) regs->rax = (regs->rax & ~0xFFULL) | __inbyte(port);
        else if (size == 1) regs->rax = (regs->rax & ~0xFFFFULL) | __inword(port);
        else regs->rax = __indword(port);
    } else {
        if (size == 0) __outbyte(port, (UINT8)regs->rax);
        else if (size == 1) __outword(port, (UINT16)regs->rax);
        else __outdword(port, (UINT32)regs->rax);
    }
}

static BOOLEAN HandleXsetbv(GUEST_REGS* regs) {
    UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
    if ((cs & 3) != 0) return FALSE;
    if ((UINT32)regs->rcx != 0) return FALSE;

    UINT64 val = ((regs->rdx & 0xFFFFFFFFULL) << 32) | (regs->rax & 0xFFFFFFFFULL);
    if ((val & ~g_SupportedXcr0) != 0) return FALSE;
    if ((val & 1ULL) == 0) return FALSE;
    if ((val & 4ULL) && !(val & 2ULL)) return FALSE;

    _xsetbv(0, val);
    return TRUE;
}

extern "C" BOOLEAN VmExitDispatch(GUEST_REGS* regs) {
    UINT64 tsc_start = __rdtsc();
    UINT32 reason = (UINT32)(VmxRead(VM_EXIT_REASON) & 0xFFFF);
    UINT64 rip = VmxRead(GUEST_RIP);
    UINT64 len = VmxRead(VM_EXIT_INSTRUCTION_LEN);

    InterlockedIncrement64(&g_ExitCount);

    if (reason == 0) { // Exception or NMI
        UINT32 intr_info = (UINT32)VmxRead(VM_EXIT_INTR_INFO);
        UINT32 entry_intr = intr_info & 0x80000FFFU;
        if (((entry_intr >> 8) & 0x7) == 2) {
            UINT64 intr_state = VmxRead(GUEST_INTERRUPTIBILITY_INFO);
            VmxWrite(GUEST_INTERRUPTIBILITY_INFO, intr_state & ~(1ULL << 3));
        }
        VmxWrite(VM_ENTRY_INTR_INFO_FIELD, entry_intr);
        if (entry_intr & (1U << 11)) {
            VmxWrite(VM_ENTRY_EXCEPTION_ERROR_CODE, VmxRead(VM_EXIT_INTR_ERROR_CODE));
        }
        return TRUE;
    }

    if (reason == 3 || reason == 4) { // INIT / SIPI
        return TRUE;
    }

    if (reason == 10) { // CPUID (Stealth + Authenticated Telemetry)
        UINT32 leaf = (UINT32)regs->rax;
        UINT32 subleaf = (UINT32)regs->rcx;

        if (leaf == HV_CPUID_SIGNATURE_LEAF && subleaf == HV_AUTH_MAGIC) {
            regs->rax = (UINT32)g_ExitCount;
            regs->rbx = 0x6E696854; // "Thin"
            regs->rcx = 0x522D5648; // "HV-R"
            regs->rdx = 0x31676E69; // "ing1"
        } else if (leaf == HV_CPUID_TELEMETRY_LEAF && subleaf == HV_AUTH_MAGIC) {
            regs->rax = (UINT32)g_EptViolations;
            regs->rbx = (UINT32)(g_Ept.Eptp & 0xFFFFFFFFULL);
            regs->rcx = (UINT32)(g_Ept.Eptp >> 32);
            regs->rdx = g_Ept.Active ? 0x45505434 : 0; // "EPT4"
        } else {
            int cpu_info[4] = { 0 };
            __cpuidex(cpu_info, (int)leaf, (int)subleaf);
            if (leaf == 1) {
                cpu_info[2] &= ~(1 << 31);
            }
            regs->rax = (UINT32)cpu_info[0];
            regs->rbx = (UINT32)cpu_info[1];
            regs->rcx = (UINT32)cpu_info[2];
            regs->rdx = (UINT32)cpu_info[3];
        }

        AdvanceGuestRip(rip, len);

        // Apply TSC_OFFSET compensation only for User-Mode (Ring 3) callers so Kernel TSC stays synced
        UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
        if ((cs & 3) == 3) {
            UINT64 proc_ctl = VmxRead(CPU_BASED_VM_EXEC_CTRL);
            if (proc_ctl & (1ULL << 3)) {
                UINT64 tsc_end = __rdtsc();
                if (tsc_end > tsc_start) {
                    UINT64 delta = tsc_end - tsc_start;
                    if (delta > 2500) delta = 2500;
                    if (delta > 90) {
                        UINT64 cur_off = VmxRead(TSC_OFFSET);
                        VmxWrite(TSC_OFFSET, cur_off - (delta - 90));
                        InterlockedIncrement(&g_TscCompensatedCount);
                    }
                }
            }
        }
        return TRUE;
    }

    if (reason == 12 || reason == 36 || reason == 39 || reason == 40) {
        _mm_pause();
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 13 || reason == 54) {
        __wbinvd();
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 14) {
        __invlpg((void*)VmxRead(EXIT_QUALIFICATION));
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 15) {
        UINT64 val = __readpmc((ULONG)regs->rcx);
        regs->rax = (UINT32)(val & 0xFFFFFFFFULL);
        regs->rdx = (UINT32)(val >> 32);
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 16) {
        UINT64 tsc = __rdtsc();
        regs->rax = (UINT32)(tsc & 0xFFFFFFFFULL);
        regs->rdx = (UINT32)(tsc >> 32);
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 18) { // Authenticated VMCALL
        UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
        if ((cs & 3) == 0 && regs->rax == HV_VMCALL_DEVIRTUALIZE && (UINT32)regs->rcx == HV_AUTH_MAGIC) {
            return DevirtualizeCurrentExit(regs, rip + len);
        }
        InjectUd();
        return TRUE;
    }

    if (reason >= 19 && reason <= 27) {
        InjectUd();
        return TRUE;
    }

    if (reason == 28) {
        HandleCrAccess(regs);
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 29) {
        HandleDrAccess(regs);
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 30) {
        HandleIoInstruction(regs);
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 31 || reason == 32) {
        InjectGp();
        return TRUE;
    }

    if (reason == 37) { // Monitor Trap Flag (MTF) restore on this VCPU's private EPT
        ULONG idx = KeGetCurrentProcessorNumberEx(nullptr);
        if (g_Vcpus && idx < g_CpuCount && g_Vcpus[idx].PendingRestorePte) {
            *g_Vcpus[idx].PendingRestorePte = g_Vcpus[idx].PendingRestoreVal;
            g_Vcpus[idx].PendingRestorePte = nullptr;
            INVEPT_DESCRIPTOR desc = { g_Vcpus[idx].VcpuEptp, 0 };
            AsmInvept(1, &desc);
        }
        UINT64 proc_ctl = VmxRead(CPU_BASED_VM_EXEC_CTRL);
        VmxWrite(CPU_BASED_VM_EXEC_CTRL, proc_ctl & ~(1ULL << 27));
        return TRUE;
    }

    if (reason == 48) { // EPT Violation
        UINT64 gpa = VmxRead(GUEST_PHYSICAL_ADDRESS);
        ULONG idx = KeGetCurrentProcessorNumberEx(nullptr);

        if (g_Vcpus && idx < g_CpuCount && IsCloakedCodePage(gpa)) {
            VCPU_DATA* vcpu = &g_Vcpus[idx];
            UINT64* pte = GetOrSplitVcpu4KbPte(vcpu, gpa);
            if (pte) {
                UINT64 page_pa = gpa & ~0xFFFULL;
                UINT64 mem_type_bits = *pte & (0x7ULL << EPT_MEMTYPE_SHIFT);
                UINT64 exec_only_val = (page_pa & g_Ept.MaxPhysMask) | mem_type_bits | EPT_EXECUTE;

                if ((rip & ~0xFFFULL) == page_pa) {
                    *pte = (page_pa & g_Ept.MaxPhysMask) | mem_type_bits | EPT_RWX;
                } else {
                    *pte = (g_Ept.ZeroPagePa & g_Ept.MaxPhysMask) | (6ULL << EPT_MEMTYPE_SHIFT) | EPT_READ;
                    InterlockedIncrement(&g_CloakReadBlocks);
                }

                INVEPT_DESCRIPTOR desc = { vcpu->VcpuEptp, 0 };
                AsmInvept(1, &desc);

                vcpu->PendingRestorePte = pte;
                vcpu->PendingRestoreVal = exec_only_val;

                UINT64 proc_ctl = VmxRead(CPU_BASED_VM_EXEC_CTRL);
                VmxWrite(CPU_BASED_VM_EXEC_CTRL, proc_ctl | (1ULL << 27));
                return TRUE;
            }
        }

        InterlockedIncrement64(&g_EptViolations);
        VCPU_DATA* cur_vcpu = (g_Vcpus && idx < g_CpuCount) ? &g_Vcpus[idx] : nullptr;
        if (MapHighMmio2MbPage(cur_vcpu, gpa)) {
            return TRUE;
        }
        if (InterlockedCompareExchange64(&g_Telemetry.UnexpectedReason, 48, -1) == -1) {
            g_Telemetry.UnexpectedQual = gpa;
            g_Telemetry.UnexpectedRip = rip;
        }
        UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
        if ((cs & 3) == 0) {
            return DevirtualizeCurrentExit(regs, rip);
        }
        InjectGp();
        return TRUE;
    }

    if (reason == 49) { // EPT Misconfiguration
        UINT64 gpa = VmxRead(GUEST_PHYSICAL_ADDRESS);
        if (InterlockedCompareExchange64(&g_Telemetry.UnexpectedReason, 49, -1) == -1) {
            g_Telemetry.UnexpectedQual = gpa;
            g_Telemetry.UnexpectedRip = rip;
        }
        UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
        if ((cs & 3) == 0) {
            return DevirtualizeCurrentExit(regs, rip);
        }
        InjectGp();
        return TRUE;
    }

    if (reason == 51) {
        unsigned int aux = 0;
        UINT64 tsc = __rdtscp(&aux);
        regs->rax = (UINT32)(tsc & 0xFFFFFFFFULL);
        regs->rdx = (UINT32)(tsc >> 32);
        regs->rcx = aux;
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    if (reason == 55) {
        if (!HandleXsetbv(regs)) {
            InjectGp();
            return TRUE;
        }
        AdvanceGuestRip(rip, len);
        return TRUE;
    }

    UINT16 cs = (UINT16)VmxRead(GUEST_CS_SELECTOR);
    if (InterlockedCompareExchange64(&g_Telemetry.UnexpectedReason, (LONG64)reason, -1) == -1) {
        g_Telemetry.UnexpectedQual = VmxRead(EXIT_QUALIFICATION);
        g_Telemetry.UnexpectedRip = rip;
    }

    if ((cs & 3) == 0) {
        return DevirtualizeCurrentExit(regs, rip);
    }

    InjectUd();
    return TRUE;
}

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG info = 0;

    if (code == IOCTL_THINHV_TELEMETRY) {
        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(HV_TELEMETRY_DATA)) {
            g_Telemetry.ExitCount = g_ExitCount;
            g_Telemetry.EptViolations = g_EptViolations;
            g_Telemetry.Eptp = g_Ept.Eptp;
            g_Telemetry.EptActive = g_Ept.Active ? 1 : 0;
            ULONG active = 0;
            if (g_Vcpus) {
                for (ULONG i = 0; i < g_CpuCount; i++) {
                    if (g_Vcpus[i].Virtualized) active++;
                }
            }
            g_Telemetry.VirtualizedCpus = active;
            g_Telemetry.TotalCpus = g_CpuCount;
            g_Telemetry.CloakedPages = g_Ept.CloakedCount;
            g_Telemetry.CloakReadBlocks = (UINT32)g_CloakReadBlocks;
            g_Telemetry.TscCompensatedCount = (UINT32)g_TscCompensatedCount;
            g_Telemetry.StealthFlags = (g_Ept.ExecuteOnlySupported ? 1U : 0U) | (1U << 1) | (1U << 2);
            RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &g_Telemetry, sizeof(HV_TELEMETRY_DATA));
            status = STATUS_SUCCESS;
            info = sizeof(HV_TELEMETRY_DATA);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
    } else if (code == IOCTL_THINHV_SELF_READ_TEST) {
        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(UINT64)) {
            UINT64 fn_addr = (UINT64)(ULONG_PTR)&VmExitDispatch;
            UINT64 read_val = *(volatile UINT64*)fn_addr;
            *(UINT64*)Irp->AssociatedIrp.SystemBuffer = read_val;
            status = STATUS_SUCCESS;
            info = sizeof(UINT64);
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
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
            int cpu_info[4] = { 0 };
            __cpuidex(cpu_info, HV_CPUID_SIGNATURE_LEAF, HV_AUTH_MAGIC);
            if (cpu_info[1] == 0x6E696854) {
                AsmVmCall(HV_VMCALL_DEVIRTUALIZE, HV_AUTH_MAGIC);
            }
            KeRevertToUserGroupAffinityThread(&old_aff);
            g_Vcpus[i].Virtualized = FALSE;
        }
        if (g_Vcpus[i].EptPrivPoolVa) MmFreeContiguousMemory(g_Vcpus[i].EptPrivPoolVa);
        if (g_Vcpus[i].EptPdptVa) MmFreeContiguousMemory(g_Vcpus[i].EptPdptVa);
        if (g_Vcpus[i].EptPml4Va) MmFreeContiguousMemory(g_Vcpus[i].EptPml4Va);
        if (g_Vcpus[i].VmxonVa) MmFreeContiguousMemory(g_Vcpus[i].VmxonVa);
        if (g_Vcpus[i].VmcsVa) MmFreeContiguousMemory(g_Vcpus[i].VmcsVa);
        if (g_Vcpus[i].MsrBitmapVa) MmFreeContiguousMemory(g_Vcpus[i].MsrBitmapVa);
        if (g_Vcpus[i].XssBitmapVa) MmFreeContiguousMemory(g_Vcpus[i].XssBitmapVa);
        if (g_Vcpus[i].HostStackVa) ExFreePoolWithTag(g_Vcpus[i].HostStackVa, 'vHyT');
    }
    ExFreePoolWithTag(g_Vcpus, 'vHyT');
    g_Vcpus = nullptr;
}

static void SystemCr3Worker(PVOID Context) {
    UNREFERENCED_PARAMETER(Context);
    g_SystemCr3 = __readcr3();
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS CaptureSystemCr3() {
    HANDLE thread_handle = nullptr;
    NTSTATUS status = PsCreateSystemThread(&thread_handle, THREAD_ALL_ACCESS, nullptr, nullptr, nullptr, SystemCr3Worker, nullptr);
    if (!NT_SUCCESS(status)) return status;

    PVOID thread_obj = nullptr;
    status = ObReferenceObjectByHandle(thread_handle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, &thread_obj, nullptr);
    ZwClose(thread_handle);
    if (!NT_SUCCESS(status)) return status;

    KeWaitForSingleObject(thread_obj, Executive, KernelMode, FALSE, nullptr);
    ObDereferenceObject(thread_obj);
    return g_SystemCr3 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static void DriverUnload(PDRIVER_OBJECT DriverObject) {
    FreeAllVcpus();
    FreeEpt();
    UNICODE_STRING sym_name = RTL_CONSTANT_STRING(L"\\DosDevices\\ThinHypervisor");
    IoDeleteSymbolicLink(&sym_name);
    if (DriverObject->DeviceObject) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    g_Telemetry.UnexpectedReason = -1;

    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;

    if (!IsVmxSupported()) {
        return STATUS_NOT_SUPPORTED;
    }

    NTSTATUS status = CaptureSystemCr3();
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (!InitializeIdentityEpt()) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    CollectDriverCodePages(DriverObject->DriverStart);

    UNICODE_STRING dev_name = RTL_CONSTANT_STRING(L"\\Device\\ThinHypervisor");
    UNICODE_STRING sym_name = RTL_CONSTANT_STRING(L"\\DosDevices\\ThinHypervisor");
    PDEVICE_OBJECT dev_obj = nullptr;
    status = IoCreateDevice(DriverObject, 0, &dev_name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &dev_obj);
    if (!NT_SUCCESS(status)) {
        FreeEpt();
        return status;
    }
    status = IoCreateSymbolicLink(&sym_name, &dev_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(dev_obj);
        FreeEpt();
        return status;
    }

    int cpu_info[4] = { 0 };
    __cpuidex(cpu_info, 0x0D, 0);
    g_SupportedXcr0 = ((UINT64)(UINT32)cpu_info[3] << 32) | (UINT32)cpu_info[0];

    g_CpuCount = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    g_Vcpus = (VCPU_DATA*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(VCPU_DATA) * g_CpuCount, 'vHyT');
    if (!g_Vcpus) {
        IoDeleteSymbolicLink(&sym_name);
        IoDeleteDevice(dev_obj);
        FreeEpt();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_Vcpus, sizeof(VCPU_DATA) * g_CpuCount);

    for (ULONG i = 0; i < g_CpuCount; i++) {
        PROCESSOR_NUMBER proc_num = { 0 };
        GROUP_AFFINITY aff = { 0 }, old_aff = { 0 };
        KeGetProcessorNumberFromIndex(i, &proc_num);
        aff.Group = proc_num.Group;
        aff.Mask = 1ULL << proc_num.Number;
        KeSetSystemGroupAffinityThread(&aff, &old_aff);

        BOOLEAN ok = VirtualizeCurrentCpu(&g_Vcpus[i], i);
        KeRevertToUserGroupAffinityThread(&old_aff);

        if (!ok) {
            FreeAllVcpus();
            IoDeleteSymbolicLink(&sym_name);
            IoDeleteDevice(dev_obj);
            FreeEpt();
            return STATUS_HV_OPERATION_FAILED;
        }
    }

    return STATUS_SUCCESS;
}