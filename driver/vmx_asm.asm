EXTERN VmExitDispatch : PROC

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

    ; VMLAUNCH failed if execution reaches here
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
    sub rsp, 10h            ; Reserve space for rip and rflags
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

    sub rsp, 60h            ; Save volatile XMM0-XMM5 (16-byte aligned)
    movaps [rsp + 00h], xmm0
    movaps [rsp + 10h], xmm1
    movaps [rsp + 20h], xmm2
    movaps [rsp + 30h], xmm3
    movaps [rsp + 40h], xmm4
    movaps [rsp + 50h], xmm5

    lea rcx, [rsp + 60h]    ; GUEST_REGS*
    sub rsp, 20h            ; Shadow space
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

    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8              ; Skip rsp slot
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

devirtualize:
    vmxoff

    mov rax, [rsp + 80h]    ; regs->rip
    mov rdx, [rsp + 88h]    ; regs->rflags
    mov rcx, [rsp + 20h]    ; regs->rsp
    sub rcx, 10h
    mov [rcx + 8], rax      ; Guest return RIP
    mov [rcx], rdx          ; Guest RFLAGS
    mov [rsp + 20h], rcx    ; Adjusted guest RSP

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

    mov rsp, [rsp - 60h]    ; Switch to adjusted guest RSP
    popfq
    ret
AsmVmExitHandler ENDP

END