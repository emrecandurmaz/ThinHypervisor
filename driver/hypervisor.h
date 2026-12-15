#pragma once
#include <ntddk.h>
#include <intrin.h>

#define HV_CPUID_SIGNATURE_LEAF   0x13371337U
#define HV_CPUID_TELEMETRY_LEAF   0x13371338U
#define HV_VMCALL_DEVIRTUALIZE    0x13371337ULL
#define HOST_STACK_SIZE           0x6000

// VMX MSRs
#define MSR_IA32_FEATURE_CONTROL      0x03A
#define MSR_IA32_VMX_BASIC            0x480
#define MSR_IA32_VMX_PINBASED_CTLS    0x481
#define MSR_IA32_VMX_PROCBASED_CTLS   0x482
#define MSR_IA32_VMX_EXIT_CTLS        0x483
#define MSR_IA32_VMX_ENTRY_CTLS       0x484
#define MSR_IA32_VMX_CR0_FIXED0       0x486
#define MSR_IA32_VMX_CR0_FIXED1       0x487
#define MSR_IA32_VMX_CR4_FIXED0       0x488
#define MSR_IA32_VMX_CR4_FIXED1       0x489
#define MSR_IA32_VMX_PROCBASED_CTLS2  0x48B
#define MSR_IA32_VMX_TRUE_PINBASED    0x48D
#define MSR_IA32_VMX_TRUE_PROCBASED   0x48E
#define MSR_IA32_VMX_TRUE_EXIT        0x48F
#define MSR_IA32_VMX_TRUE_ENTRY       0x490

#define MSR_IA32_SYSENTER_CS          0x174
#define MSR_IA32_SYSENTER_ESP         0x175
#define MSR_IA32_SYSENTER_EIP         0x176
#define MSR_IA32_FS_BASE              0xC0000100
#define MSR_IA32_GS_BASE              0xC0000101

// VMCS Field Encodings
enum VMCS_FIELDS : ULONG {
    GUEST_ES_SELECTOR             = 0x0800,
    GUEST_CS_SELECTOR             = 0x0802,
    GUEST_SS_SELECTOR             = 0x0804,
    GUEST_DS_SELECTOR             = 0x0806,
    GUEST_FS_SELECTOR             = 0x0808,
    GUEST_GS_SELECTOR             = 0x080A,
    GUEST_LDTR_SELECTOR           = 0x080C,
    GUEST_TR_SELECTOR             = 0x080E,
    HOST_ES_SELECTOR              = 0x0C00,
    HOST_CS_SELECTOR              = 0x0C02,
    HOST_SS_SELECTOR              = 0x0C04,
    HOST_DS_SELECTOR              = 0x0C06,
    HOST_FS_SELECTOR              = 0x0C08,
    HOST_GS_SELECTOR              = 0x0C0A,
    HOST_TR_SELECTOR              = 0x0C0C,
    MSR_BITMAP                    = 0x2004,
    XSS_EXITING_BITMAP            = 0x202C,
    VMCS_LINK_POINTER             = 0x2800,
    PIN_BASED_VM_EXEC_CTRL        = 0x4000,
    CPU_BASED_VM_EXEC_CTRL        = 0x4002,
    VM_EXIT_CONTROLS              = 0x400C,
    VM_ENTRY_CONTROLS             = 0x4012,
    VM_ENTRY_INTR_INFO_FIELD      = 0x4016,
    VM_ENTRY_EXCEPTION_ERROR_CODE = 0x4018,
    SECONDARY_VM_EXEC_CTRL        = 0x401E,
    VM_INSTRUCTION_ERROR          = 0x4400,
    VM_EXIT_REASON                = 0x4402,
    VM_EXIT_INTR_INFO             = 0x4404,
    VM_EXIT_INTR_ERROR_CODE       = 0x4406,
    VM_EXIT_INSTRUCTION_LEN       = 0x440C,
    GUEST_ES_LIMIT                = 0x4800,
    GUEST_CS_LIMIT                = 0x4802,
    GUEST_SS_LIMIT                = 0x4804,
    GUEST_DS_LIMIT                = 0x4806,
    GUEST_FS_LIMIT                = 0x4808,
    GUEST_GS_LIMIT                = 0x480A,
    GUEST_LDTR_LIMIT              = 0x480C,
    GUEST_TR_LIMIT                = 0x480E,
    GUEST_GDTR_LIMIT              = 0x4810,
    GUEST_IDTR_LIMIT              = 0x4812,
    GUEST_ES_AR_BYTES             = 0x4814,
    GUEST_CS_AR_BYTES             = 0x4816,
    GUEST_SS_AR_BYTES             = 0x4818,
    GUEST_DS_AR_BYTES             = 0x481A,
    GUEST_FS_AR_BYTES             = 0x481C,
    GUEST_GS_AR_BYTES             = 0x481E,
    GUEST_LDTR_AR_BYTES           = 0x4820,
    GUEST_TR_AR_BYTES             = 0x4822,
    GUEST_INTERRUPTIBILITY_INFO   = 0x4824,
    GUEST_ACTIVITY_STATE          = 0x4826,
    GUEST_SYSENTER_CS             = 0x482A,
    HOST_SYSENTER_CS              = 0x4C00,
    CR0_GUEST_HOST_MASK           = 0x6000,
    CR4_GUEST_HOST_MASK           = 0x6002,
    CR0_READ_SHADOW               = 0x6004,
    CR4_READ_SHADOW               = 0x6006,
    EXIT_QUALIFICATION            = 0x6400,
    GUEST_CR0                     = 0x6800,
    GUEST_CR3                     = 0x6802,
    GUEST_CR4                     = 0x6804,
    GUEST_ES_BASE                 = 0x6806,
    GUEST_CS_BASE                 = 0x6808,
    GUEST_SS_BASE                 = 0x680A,
    GUEST_DS_BASE                 = 0x680C,
    GUEST_FS_BASE                 = 0x680E,
    GUEST_GS_BASE                 = 0x6810,
    GUEST_LDTR_BASE               = 0x6812,
    GUEST_TR_BASE                 = 0x6814,
    GUEST_GDTR_BASE               = 0x6816,
    GUEST_IDTR_BASE               = 0x6818,
    GUEST_DR7                     = 0x681A,
    GUEST_RSP                     = 0x681C,
    GUEST_RIP                     = 0x681E,
    GUEST_RFLAGS                  = 0x6820,
    GUEST_SYSENTER_ESP            = 0x6824,
    GUEST_SYSENTER_EIP            = 0x6826,
    HOST_CR0                      = 0x6C00,
    HOST_CR3                      = 0x6C02,
    HOST_CR4                      = 0x6C04,
    HOST_FS_BASE                  = 0x6C06,
    HOST_GS_BASE                  = 0x6C08,
    HOST_TR_BASE                  = 0x6C0A,
    HOST_GDTR_BASE                = 0x6C0C,
    HOST_IDTR_BASE                = 0x6C0E,
    HOST_SYSENTER_ESP             = 0x6C10,
    HOST_SYSENTER_EIP             = 0x6C12,
    HOST_RSP                      = 0x6C14,
    HOST_RIP                      = 0x6C16
};

#pragma pack(push, 1)
struct DESCRIPTOR_TABLE_REG {
    UINT16 Limit;
    UINT64 Base;
};
#pragma pack(pop)

struct GUEST_REGS {
    UINT64 rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    UINT64 r8, r9, r10, r11, r12, r13, r14, r15;
    UINT64 rip, rflags;
};

struct VCPU_DATA {
    PVOID VmxonVa;
    UINT64 VmxonPa;
    PVOID VmcsVa;
    UINT64 VmcsPa;
    PVOID MsrBitmapVa;
    UINT64 MsrBitmapPa;
    PVOID XssBitmapVa;
    UINT64 XssBitmapPa;
    PVOID HostStackVa;
    BOOLEAN Virtualized;
};

extern "C" {
    BOOLEAN AsmVmxLaunch();
    void AsmVmExitHandler();
    void AsmVmCall(UINT64 hypercall_id);
    UINT16 AsmReadCs();
    UINT16 AsmReadSs();
    UINT16 AsmReadDs();
    UINT16 AsmReadEs();
    UINT16 AsmReadFs();
    UINT16 AsmReadGs();
    UINT16 AsmReadLdtr();
    UINT16 AsmReadTr();
    void AsmSgdt(DESCRIPTOR_TABLE_REG* gdtr);
    void AsmSidt(DESCRIPTOR_TABLE_REG* idtr);
    UINT32 AsmLoadAccessRights(UINT16 selector);
    BOOLEAN VmExitDispatch(GUEST_REGS* regs);
    void OnVmResumeFailed(GUEST_REGS* regs);
}