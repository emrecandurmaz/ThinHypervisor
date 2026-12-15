EXTERN VmExitDispatch : PROC
EXTERN OnVmResumeFailed : PROC
EXTERN g_AsmExitCount : QWORD
EXTERN g_AsmLastReason : QWORD
EXTERN g_AsmLastQual : QWORD
EXTERN g_AsmLastRip : QWORD
EXTERN g_AsmStage : QWORD

.code

AsmReadCs PROC
    mov ax, cs
    ret
AsmReadCs ENDP

AsmReadSs PROC
    mov ax, ss
    ret
AsmReadSs ENDP

AsmReadDs PROC
    mov ax, ds
    ret
AsmReadDs ENDP

AsmReadEs PROC
    mov ax, es
    ret
AsmReadEs ENDP

AsmReadFs PROC
    mov ax, fs
    ret
AsmReadFs ENDP

AsmReadGs PROC
    mov ax, gs
    ret
AsmReadGs ENDP

AsmReadLdtr PROC
    sldt ax
    ret
AsmReadLdtr ENDP

AsmReadTr PROC
    str ax
    ret
AsmReadTr ENDP

AsmSgdt PROC
    sgdt [rcx]
    ret
AsmSgdt ENDP

AsmSidt PROC
    sidt [rcx]
    ret
AsmSidt ENDP

AsmLoadAccessRights PROC
    lar eax, ecx
    jz lar_ok
    xor eax, eax
lar_ok:
    ret
AsmLoadAccessRights ENDP

AsmVmCall PROC
    mov rax, rcx
    vmcall
    ret
AsmVmCall ENDP

AsmVmxLaunch PROC
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    pushfq

    mov rax, 681Ch          ; GUEST_RSP
    vmwrite rax, rsp

    mov rax, 681Eh          ; GUEST_RIP
    lea rdx, [guest_resume]
    vmwrite rax, rdx

    vmlaunch

    popfq
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    xor al, al
    ret

guest_resume:
    popfq
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    mov al, 1
    ret
AsmVmxLaunch ENDP

AsmVmExitHandler PROC
    sub rsp, 10h
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push rsp
    push rbx
    push rdx
    push rcx
    push rax

    mov qword ptr [g_AsmStage], 1
    lock inc qword ptr [g_AsmExitCount]

    mov eax, 4402h          ; VM_EXIT_REASON
    vmread rdx, rax
    mov [g_AsmLastReason], rdx

    mov eax, 6400h          ; EXIT_QUALIFICATION
    vmread rdx, rax
    mov [g_AsmLastQual], rdx

    mov eax, 681Eh          ; GUEST_RIP
    vmread rdx, rax
    mov [g_AsmLastRip], rdx

    sub rsp, 60h
    movaps [rsp + 00h], xmm0
    movaps [rsp + 10h], xmm1
    movaps [rsp + 20h], xmm2
    movaps [rsp + 30h], xmm3
    movaps [rsp + 40h], xmm4
    movaps [rsp + 50h], xmm5

    lea rcx, [rsp + 60h]
    sub rsp, 20h
    call VmExitDispatch
    add rsp, 20h

    movaps xmm0, [rsp + 00h]
    movaps xmm1, [rsp + 10h]
    movaps xmm2, [rsp + 20h]
    movaps xmm3, [rsp + 30h]
    movaps xmm4, [rsp + 40h]
    movaps xmm5, [rsp + 50h]
    add rsp, 60h

    test al, al
    jz devirtualize

    mov qword ptr [g_AsmStage], 2

    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15
    add rsp, 10h
    vmresume

    sub rsp, 90h
    mov [rsp + 00h], rax
    mov [rsp + 08h], rcx
    mov [rsp + 10h], rdx
    mov [rsp + 18h], rbx
    mov [rsp + 28h], rbp
    mov [rsp + 30h], rsi
    mov [rsp + 38h], rdi
    mov [rsp + 40h], r8
    mov [rsp + 48h], r9
    mov [rsp + 50h], r10
    mov [rsp + 58h], r11
    mov [rsp + 60h], r12
    mov [rsp + 68h], r13
    mov [rsp + 70h], r14
    mov [rsp + 78h], r15

    mov rcx, rsp
    sub rsp, 20h
    call OnVmResumeFailed
    add rsp, 20h
    jmp devirtualize

devirtualize:
    mov qword ptr [g_AsmStage], 3

    mov r8, 680Eh           ; GUEST_FS_BASE
    vmread r9, r8
    mov r8, 6810h           ; GUEST_GS_BASE
    vmread r10, r8
    mov r8, 6802h           ; GUEST_CR3
    vmread r11, r8

    vmxoff

    mov rax, cr3
    cmp rax, r11
    je skip_cr3_restore
    mov cr3, r11
skip_cr3_restore:

    mov ax, 2Bh
    mov ds, ax
    mov es, ax
    mov gs, ax
    mov ax, 53h
    mov fs, ax

    mov ecx, 0C0000100h     ; MSR_IA32_FS_BASE
    mov eax, r9d
    mov rdx, r9
    shr rdx, 32
    wrmsr

    mov ecx, 0C0000101h     ; MSR_IA32_GS_BASE
    mov eax, r10d
    mov rdx, r10
    shr rdx, 32
    wrmsr

    mov rax, [rsp + 80h]
    mov rdx, [rsp + 88h]
    mov rcx, [rsp + 20h]
    sub rcx, 10h
    mov [rcx + 8], rax
    mov [rcx], rdx
    mov [rsp + 20h], rcx

    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15

    mov rsp, [rsp - 60h]
    popfq
    ret
AsmVmExitHandler ENDP

END