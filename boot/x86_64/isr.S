/* Fermix OS — x86_64 ISR Stubs, IRQ0 PIT Handler, Context Switch, GDT/TSS Reload,
 * SMP Per-CPU GS Syscall Isolation (`swapgs`), and Controlled Fault Self-Test.
 */

.section .text
.code64

.extern x86_64_exception_handler
.extern x86_64_irq0_handler
.extern x86_64_apic_timer_handler
.extern x86_64_syscall_dispatch
.extern kthread_on_exit

/* Per-CPU GS struct layout (`PerCpuGs` in hal/x86_core.fmx, 64-byte aligned):
 *   %gs:0   -> syscall_stack_top (uint64_t)
 *   %gs:8   -> ring3_user_rsp    (uint64_t)
 *   %gs:16  -> ring3_kernel_rsp  (uint64_t)
 *   %gs:24  -> ring3_exit_code   (int64_t)
 */
.set PERCPU_SYSCALL_STACK_TOP, 0
.set PERCPU_RING3_USER_RSP,    8
.set PERCPU_RING3_KERNEL_RSP,  16
.set PERCPU_RING3_EXIT_CODE,   24

.macro ISR_NOERR vec
.global isr_stub_\vec
isr_stub_\vec:
    pushq $0
    pushq $\vec
    jmp isr_common_stub
.endm

.macro ISR_ERR vec
.global isr_stub_\vec
isr_stub_\vec:
    pushq $\vec
    jmp isr_common_stub
.endm

/* Architectural x86_64 CPU exceptions (vectors 0..31) */
ISR_NOERR 0   /* #DE Divide Error */
ISR_NOERR 1   /* #DB Debug */
ISR_NOERR 2   /* NMI */
ISR_NOERR 3   /* #BP Breakpoint */
ISR_NOERR 4   /* #OF Overflow */
ISR_NOERR 5   /* #BR Bound Range Exceeded */
ISR_NOERR 6   /* #UD Invalid Opcode */
ISR_NOERR 7   /* #NM Device Not Available */
ISR_ERR   8   /* #DF Double Fault */
ISR_NOERR 9   /* Coprocessor Segment Overrun */
ISR_ERR   10  /* #TS Invalid TSS */
ISR_ERR   11  /* #NP Segment Not Present */
ISR_ERR   12  /* #SS Stack-Segment Fault */
ISR_ERR   13  /* #GP General Protection Fault */
ISR_ERR   14  /* #PF Page Fault */
ISR_NOERR 15  /* Reserved */
ISR_NOERR 16  /* #MF x87 Floating-Point */
ISR_ERR   17  /* #AC Alignment Check */
ISR_NOERR 18  /* #MC Machine Check */
ISR_NOERR 19  /* #XM SIMD Floating-Point */
ISR_NOERR 20  /* #VE Virtualization */
ISR_ERR   21  /* #CP Control Protection */
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29  /* #VC VMM Communication */
ISR_ERR   30  /* #SX Security Exception */
ISR_NOERR 31

.global isr_stub_default
isr_stub_default:
    pushq $0
    pushq $255
    jmp isr_common_stub

isr_common_stub:
    cld
    testq $3, 24(%rsp)
    jz 1f
    swapgs
1:
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %r11
    pushq %r10
    pushq %r9
    pushq %r8
    pushq %rbp
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rbx
    pushq %rax

    movq %rsp, %rdi
    movq %rsp, %rbx
    andq $-16, %rsp
    call x86_64_exception_handler
    movq %rbx, %rsp

    popq %rax
    popq %rbx
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rbp
    popq %r8
    popq %r9
    popq %r10
    popq %r11
    popq %r12
    popq %r13
    popq %r14
    popq %r15

    testq $3, 24(%rsp)
    jz 2f
    swapgs
2:
    addq $16, %rsp
    iretq

/* IDT vector 32: 8259 PIC Master IRQ0 (PIT Channel 0 periodic timer). */
.global irq0_stub
irq0_stub:
    cld
    testq $3, 8(%rsp)
    jz 1f
    swapgs
1:
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %r11
    pushq %r10
    pushq %r9
    pushq %r8
    pushq %rbp
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rbx
    pushq %rax

    movq %rsp, %rbx
    andq $-16, %rsp
    call x86_64_irq0_handler
    movq %rbx, %rsp

    popq %rax
    popq %rbx
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rbp
    popq %r8
    popq %r9
    popq %r10
    popq %r11
    popq %r12
    popq %r13
    popq %r14
    popq %r15

    testq $3, 8(%rsp)
    jz 2f
    swapgs
2:
    iretq

/* IDT vector 48 (0x30): Local APIC Periodic Timer IRQ. */
.global apic_timer_stub
apic_timer_stub:
    cld
    testq $3, 8(%rsp)
    jz 1f
    swapgs
1:
    pushq %r15
    pushq %r14
    pushq %r13
    pushq %r12
    pushq %r11
    pushq %r10
    pushq %r9
    pushq %r8
    pushq %rbp
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rbx
    pushq %rax

    movq %rsp, %rbx
    andq $-16, %rsp
    call x86_64_apic_timer_handler
    movq %rbx, %rsp

    popq %rax
    popq %rbx
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rbp
    popq %r8
    popq %r9
    popq %r10
    popq %r11
    popq %r12
    popq %r13
    popq %r14
    popq %r15

    testq $3, 8(%rsp)
    jz 2f
    swapgs
2:
    iretq

/* IDT vector 255 (0xFF): Local APIC Spurious Interrupt (no EOI). */
.global apic_spurious_stub
apic_spurious_stub:
    iretq

/* void fmx_context_switch(uint64_t *old_rsp, uint64_t new_rsp)
 * Callee-saved x86_64 kernel thread context switch (SysV ABI).
 */
.global fmx_context_switch
fmx_context_switch:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, (%rdi)
    movq %rsi, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret

/* Entry trampoline for newly spawned kernel threads.
 * Entered via `ret` from fmx_context_switch with:
 *   r12 = worker entry function pointer (void (*)(int64_t))
 *   r13 = worker tid (int64_t)
 */
.global fmx_kthread_entry
fmx_kthread_entry:
    andq $-16, %rsp
    sti
    movq %r13, %rdi
    call *%r12
    call kthread_on_exit
1:
    cli
    hlt
    jmp 1b

/* void hal_load_gdt_and_tss(const void *gdtr, uint16_t tss_selector) */
.global hal_load_gdt_and_tss
hal_load_gdt_and_tss:
    lgdt (%rdi)
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    /* Reload CS = 0x08 via far return */
    pushq $0x08
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:
    movw %si, %ax
    ltr %ax
    ret

/* Controlled exception self-test triggers with deterministic fault/resume RIPs */
.global hal_test_trigger_de
.global hal_test_de_fault_rip
.global hal_test_de_resume_rip
hal_test_trigger_de:
    xorq %rdx, %rdx
    movq $1, %rax
    xorq %rcx, %rcx
hal_test_de_fault_rip:
    divq %rcx
hal_test_de_resume_rip:
    ret

.global hal_test_trigger_ud
.global hal_test_ud_fault_rip
.global hal_test_ud_resume_rip
hal_test_trigger_ud:
hal_test_ud_fault_rip:
    ud2
hal_test_ud_resume_rip:
    ret

/* void hal_test_trigger_pf(uint64_t unmapped_addr) */
.global hal_test_trigger_pf
.global hal_test_pf_fault_rip
.global hal_test_pf_resume_rip
hal_test_trigger_pf:
hal_test_pf_fault_rip:
    movq (%rdi), %rax
hal_test_pf_resume_rip:
    ret

/* int64_t hal_enter_ring3(uint64_t user_rip, uint64_t user_rsp)
 * Saves kernel callee-saved registers & RSP in per-CPU GS, swaps to user GS,
 * then drops to CPL=3 via iretq. Returns cleanly on SYS_EXIT (rax = 60).
 */
.global hal_enter_ring3
hal_enter_ring3:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, %gs:PERCPU_RING3_KERNEL_RSP

    pushq $0x1B         /* User SS (g_gdt[3] | RPL=3) */
    pushq %rsi          /* User RSP */
    pushq $0x202        /* User RFLAGS (IF=1, bit 1=1) */
    pushq $0x23         /* User CS (g_gdt[4] | RPL=3) */
    pushq %rdi          /* User RIP */
    cli                 /* Prevent IRQ between swapgs and iretq */
    swapgs              /* Switch active GS to user GS (kernel per-CPU -> IA32_KERNEL_GS_BASE) */
    iretq

/* x86_64 LSTAR syscall entry (CPL=0, CS=0x08, SS=0x10, IF=0 via SFMASK).
 * Hardware saved: rcx = user RIP, r11 = user RFLAGS.
 * User ABI: rax = num, rdi = arg0, rsi = arg1, rdx = arg2.
 * SMP-safe: uses swapgs + per-CPU GS struct for stack & Ring-3 state isolation.
 */
.global syscall_entry
syscall_entry:
    swapgs              /* Load kernel per-CPU GS from IA32_KERNEL_GS_BASE */
    cld
    movq %rsp, %gs:PERCPU_RING3_USER_RSP
    movq %gs:PERCPU_SYSCALL_STACK_TOP, %rsp

    cmpq $60, %rax
    jne 1f
    movq %rdi, %gs:PERCPU_RING3_EXIT_CODE
    movq %rdi, %rsi
    movq $60, %rdi
    xorq %rdx, %rdx
    xorq %rcx, %rcx
    andq $-16, %rsp
    call x86_64_syscall_dispatch
    movq %gs:PERCPU_RING3_KERNEL_RSP, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    movq %gs:PERCPU_RING3_EXIT_CODE, %rax
    ret
1:
    pushq %rcx
    pushq %r11
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rdx, %rcx
    movq %rsi, %rdx
    movq %rdi, %rsi
    movq %rax, %rdi
    movq %rsp, %rbx
    andq $-16, %rsp
    call x86_64_syscall_dispatch
    movq %rbx, %rsp

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    popq %r11
    popq %rcx

    cli
    /* CVE-2012-0217 mitigation: validate canonical lower-half user RIP
     * (%rcx < 0x0000800000000000) before sysretq; otherwise fall back to iretq. */
    movq %rcx, %rdx
    shrq $47, %rdx
    testq %rdx, %rdx
    jnz 2f

    movq %gs:PERCPU_RING3_USER_RSP, %rsp
    swapgs
    sysretq
2:
    pushq $0x1B                      /* User SS (g_gdt[3] | RPL=3) */
    pushq %gs:PERCPU_RING3_USER_RSP  /* User RSP */
    pushq %r11                       /* User RFLAGS */
    pushq $0x23                      /* User CS (g_gdt[4] | RPL=3) */
    pushq %rcx                       /* User RIP */
    swapgs
    iretq

.section .rodata
.align 8
.global isr_stub_table
isr_stub_table:
    .quad isr_stub_0
    .quad isr_stub_1
    .quad isr_stub_2
    .quad isr_stub_3
    .quad isr_stub_4
    .quad isr_stub_5
    .quad isr_stub_6
    .quad isr_stub_7
    .quad isr_stub_8
    .quad isr_stub_9
    .quad isr_stub_10
    .quad isr_stub_11
    .quad isr_stub_12
    .quad isr_stub_13
    .quad isr_stub_14
    .quad isr_stub_15
    .quad isr_stub_16
    .quad isr_stub_17
    .quad isr_stub_18
    .quad isr_stub_19
    .quad isr_stub_20
    .quad isr_stub_21
    .quad isr_stub_22
    .quad isr_stub_23
    .quad isr_stub_24
    .quad isr_stub_25
    .quad isr_stub_26
    .quad isr_stub_27
    .quad isr_stub_28
    .quad isr_stub_29
    .quad isr_stub_30
    .quad isr_stub_31
