; x64_stubs.asm - the ways in and out of the game's code translated to x64 (x64_rt.h; scripts/lift/x64/encode.py says
; what each register holds in it). r13 is the thread's lift_ctx; its fields below are at the fixed offsets of
; port/lifted_runtime/lift_rt.h (x64_rt.h asserts them): r[8] at 0, eip at 20h, df at 2Ah, xmm[8] at 40h, the upper
; halves of ymm0-7 at 100h.

X64_IMPORT_FN EQU -1068h                ; r12-relative slots of x64_rt.h's table that hold C functions
X64_PROBE_FN  EQU -1060h
CTX_EIP       EQU 20h
CTX_DF        EQU 2Ah

STORE_GUEST MACRO                       ; every guest register but eax
    mov     dword ptr [r13+04h], ecx
    mov     dword ptr [r13+08h], edx
    mov     dword ptr [r13+0Ch], ebx
    mov     dword ptr [r13+10h], r15d
    mov     dword ptr [r13+14h], ebp
    mov     dword ptr [r13+18h], esi
    mov     dword ptr [r13+1Ch], edi
    movaps  xmmword ptr [r13+40h], xmm0
    movaps  xmmword ptr [r13+50h], xmm1
    movaps  xmmword ptr [r13+60h], xmm2
    movaps  xmmword ptr [r13+70h], xmm3
    movaps  xmmword ptr [r13+80h], xmm4
    movaps  xmmword ptr [r13+90h], xmm5
    movaps  xmmword ptr [r13+0A0h], xmm6
    movaps  xmmword ptr [r13+0B0h], xmm7
ENDM

LOAD_GUEST MACRO
    movaps  xmm0, xmmword ptr [r13+40h]
    movaps  xmm1, xmmword ptr [r13+50h]
    movaps  xmm2, xmmword ptr [r13+60h]
    movaps  xmm3, xmmword ptr [r13+70h]
    movaps  xmm4, xmmword ptr [r13+80h]
    movaps  xmm5, xmmword ptr [r13+90h]
    movaps  xmm6, xmmword ptr [r13+0A0h]
    movaps  xmm7, xmmword ptr [r13+0B0h]
    mov     ecx, dword ptr [r13+04h]
    mov     edx, dword ptr [r13+08h]
    mov     ebx, dword ptr [r13+0Ch]
    mov     r15d, dword ptr [r13+10h]
    mov     ebp, dword ptr [r13+14h]
    mov     esi, dword ptr [r13+18h]
    mov     edi, dword ptr [r13+1Ch]
ENDM

CALL_C MACRO slot                       ; on an aligned stack; r11 (the stack at the entry) is not C's to keep
    push    r11
    mov     rbx, rsp
    and     rsp, -16
    sub     rsp, 20h
    cld
    mov     rcx, r13
    call    qword ptr [r12+slot]
    mov     rsp, rbx
    pop     r11
ENDM

.code

; uint32_t x64_enter(lift_ctx *c, uint64_t host, uint32_t ax, uint64_t *map, uint32_t fs_base)
; Runs translated code from host with the guest's state in c and the flags ax (lift_flags_pack's word: LAHF's byte in
; bits 8-15, OF in bit 0) until it leaves; the state is in c again, eip with it. Returns EFLAGS, and bit 16 (RF, which
; pushfq leaves clear) when the instruction at eip is for its lifted function (x64_fallback).
x64_enter PROC
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 28h
    movaps  xmmword ptr [rsp], xmm6
    movaps  xmmword ptr [rsp+10h], xmm7
    mov     r14d, dword ptr [rsp+28h+40h+28h]
    mov     r13, rcx
    mov     r12, r9
    mov     r10, rdx
    lea     rax, x64_landing
    push    rax                         ; where the guest's return from the entered function goes
    mov     r11, rsp
    cld
    cmp     byte ptr [r13+CTX_DF], 0
    je      forward
    std
forward:
    LOAD_GUEST
    mov     eax, r8d
    add     al, 7Fh                     ; OF
    sahf                                ; the other five
    mov     eax, dword ptr [r13]
    jmp     r10
x64_enter ENDP

; The guest returned from the function translated code was entered in; r8d is the address it returned to.
x64_landing PROC
    jmp     x64_exit
x64_landing ENDP

; Leaves translated code to go on at the guest address r8d. Every map entry without translated code is this.
x64_exit PROC
    mov     dword ptr [r13+CTX_EIP], r8d
    mov     dword ptr [r13], eax
    pushfq
    pop     r9
leave_code::
    STORE_GUEST
leave_stored::
    cld
    lea     rsp, [r11+8]
    mov     eax, r9d
    movaps  xmm6, xmmword ptr [rsp]
    movaps  xmm7, xmmword ptr [rsp+10h]
    add     rsp, 28h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
x64_exit ENDP

; The same for an instruction its lifted function has to run: no x64 form, or it faulted.
x64_fallback PROC
    mov     dword ptr [r13+CTX_EIP], r8d
    mov     dword ptr [r13], eax
    pushfq
    pop     r9
    or      r9d, 10000h
    vextractf128 xmmword ptr [r13+100h], ymm0, 1
    vextractf128 xmmword ptr [r13+110h], ymm1, 1
    vextractf128 xmmword ptr [r13+120h], ymm2, 1
    vextractf128 xmmword ptr [r13+130h], ymm3, 1
    vextractf128 xmmword ptr [r13+140h], ymm4, 1
    vextractf128 xmmword ptr [r13+150h], ymm5, 1
    vextractf128 xmmword ptr [r13+160h], ymm6, 1
    vextractf128 xmmword ptr [r13+170h], ymm7, 1
    vzeroupper
    jmp     leave_code
x64_fallback ENDP

; A guest call or jump to an import: r8d is its address, [r15d] the guest's return address, [rsp] the host's. The
; import runs on this stack, and translated code goes on where the guest returned to unless the C function says to leave.
; An API call leaves the flags undefined, and DF clear as it was; the guest gets them clear.
x64_import PROC
    mov     dword ptr [r13+CTX_EIP], r8d
    mov     dword ptr [r13], eax
    mov     byte ptr [r13+CTX_DF], 0
    STORE_GUEST
    CALL_C  X64_IMPORT_FN
    xor     r9d, r9d
    test    eax, eax
    jz      leave_stored
    LOAD_GUEST
    mov     r8d, dword ptr [r13+CTX_EIP]
    mov     eax, dword ptr [r13]
    ret
x64_import ENDP

; Before the instruction of probe r8d (scripts/lift/live_probes.py): counts it, and changes nothing of the guest's.
x64_probe PROC
    pushfq
    mov     dword ptr [r13], eax
    STORE_GUEST
    mov     edx, r8d
    CALL_C  X64_PROBE_FN
    LOAD_GUEST
    mov     eax, dword ptr [r13]
    popfq
    ret
x64_probe ENDP

END
