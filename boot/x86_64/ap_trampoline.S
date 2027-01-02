/* Fermix OS (K12) — 16-bit Real Mode -> 32-bit Protected Mode -> 64-bit Long Mode
 * AP (Application Processor) Startup Trampoline.
 *
 * Copied by BSP to physical address 0x8000 (SIPI vector 0x08) while mapped RW+NX,
 * then remapped RX (strict W^X) before INIT-SIPI-SIPI is sent via Local APIC ICR.
 *
 * Read-only mailbox at end of page 0x8000 (written by BSP prior to RX flip):
 *   0x8F00: uint64_t kernel_cr3   (PML4 physical address, < 4 GiB)
 *   0x8F08: uint64_t ap_stack_top (dedicated 64-bit AP kernel stack top)
 *   0x8F10: uint64_t ap_entry_rip (64-bit C entry `ap_entry`)
 */

.set TRAMP_BASE,      0x8000
.set MAILBOX_CR3,     0x8F00
.set MAILBOX_STACK,   0x8F08
.set MAILBOX_ENTRY,   0x8F10

.section .rodata
.align 16
.global ap_trampoline_start
.global ap_trampoline_end

.code16
ap_trampoline_start:
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    /* Load flat 32-bit/64-bit bootstrap GDT from physical 0x8000 + offset. */
    lgdtl (TRAMP_BASE + (tramp_gdtr - ap_trampoline_start))

    /* Enable Protected Mode (CR0.PE = 1). */
    movl %cr0, %eax
    orl $0x00000001, %eax
    movl %eax, %cr0

    /* Far jump into 32-bit Protected Mode (CS = 0x08). */
    ljmpl $0x08, $(TRAMP_BASE + (ap_pm32 - ap_trampoline_start))

.code32
.align 4
ap_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* Load shared pure-Fermix K3 VMM PML4 into CR3. */
    movl MAILBOX_CR3, %eax
    movl %eax, %cr3

    /* Enable PAE (CR4.PAE = bit 5). */
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    /* Enable Long Mode (LME = bit 8) and No-Execute (NXE = bit 11) in IA32_EFER. */
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Clear CR0.CD (bit 30) and CR0.NW (bit 29), then enable Paging (CR0.PG = bit 31)
     * and Write Protect (CR0.WP = bit 16). */
    movl %cr0, %eax
    andl $~((1 << 30) | (1 << 29)), %eax
    orl $((1 << 31) | (1 << 16)), %eax
    movl %eax, %cr0

    /* Far jump into 64-bit Long Mode (CS = 0x18). */
    ljmp $0x18, $(TRAMP_BASE + (ap_lm64 - ap_trampoline_start))

.code64
.align 8
ap_lm64:
    movw $0x20, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* Switch to dedicated AP kernel stack and enter 64-bit C `ap_entry()`. */
    movq MAILBOX_STACK, %rsp
    andq $-16, %rsp
    xorq %rbp, %rbp
    movq MAILBOX_ENTRY, %rax
    call *%rax

ap_halt_forever:
    cli
    hlt
    jmp ap_halt_forever

.align 8
tramp_gdt:
    .quad 0x0000000000000000 /* 0x00: Null */
    .quad 0x00CF9B000000FFFF /* 0x08: 32-bit flat code */
    .quad 0x00CF93000000FFFF /* 0x10: 32-bit flat data */
    .quad 0x00AF9B000000FFFF /* 0x18: 64-bit long-mode code */
    .quad 0x00CF93000000FFFF /* 0x20: 64-bit long-mode data (L=0) */
tramp_gdt_end:

tramp_gdtr:
    .word tramp_gdt_end - tramp_gdt - 1
    .long TRAMP_BASE + (tramp_gdt - ap_trampoline_start)

ap_trampoline_end:
