PUBLIC dumper_hook_stub
PUBLIC dumper_stub_hit_count

EXTERN dumper_on_dispatch_post : PROC
EXTERN dumper_hook_resume_va   : QWORD

.data
dumper_stub_hit_count QWORD 0

.code

dumper_hook_stub PROC
        lock inc QWORD PTR [dumper_stub_hit_count]

        push    rax
        push    rcx
        push    rdx
        push    r8
        push    r9
        push    r10
        push    r11
        sub     rsp, 28h

        lea     rcx, [rbp - 0B8h]
        lea     rdx, [rbp - 60h]
        call    dumper_on_dispatch_post

        add     rsp, 28h
        pop     r11
        pop     r10
        pop     r9
        pop     r8
        pop     rdx
        pop     rcx
        pop     rax

        mov     rdx, [rsp + 60h]

        jmp     QWORD PTR [dumper_hook_resume_va]
dumper_hook_stub ENDP

END
