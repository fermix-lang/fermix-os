/* Fermix OS — Minimal Multiboot1 -> x86_64 Long Mode Trampoline.
 *
 * Sets up 2 MiB identity-mapped page tables (first 1 GiB), enables PAE +
 * IA32_EFER.LME + Paging, loads a flat 64-bit GDT, and transfers control to
 * `kentry_x86_64` in 64-bit long mode.
 */

.section .multiboot, "a"
.align 4
.set MB_MAGIC,    0x1BADB002
.set MB_FLAGS,    0x00000003
.set MB_CHECKSUM, -(MB_MAGIC + MB_FLAGS)
    .long MB_MAGIC
    .long MB_FLAGS
    .long MB_CHECKSUM

.section .bss
.align 4096
pml4_table:
    .skip 4096
pdpt_table:
    .skip 4096
pd_table:
    .skip 4096

.align 16
stack_bottom:
    .skip 16384
stack_top:

.section .rodata
.align 8
gdt64:
    .quad 0x0000000000000000 /* Null descriptor */
    .quad 0x00AF9A000000FFFF /* 0x08: 64-bit kernel code segment */
    .quad 0x00AF92000000FFFF /* 0x10: 64-bit kernel data segment */
gdt64_end:

gdt64_ptr:
    .word gdt64_end - gdt64 - 1
    .quad gdt64

.section .text
.code32
.global _start32
.extern kentry_x86_64

_start32:
    cli

    /* Zero PML4, PDPT, and PD tables (3 * 4096 bytes) */
    movl $pml4_table, %edi
    xorl %eax, %eax
    movl $(4096 * 3 / 4), %ecx
    rep stosl

    /* PML4[0] -> PDPT (Present | RW) */
    movl $pdpt_table, %eax
    orl $0x03, %eax
    movl %eax, pml4_table

    /* PDPT[0] -> PD (Present | RW) */
    movl $pd_table, %eax
    orl $0x03, %eax
    movl %eax, pdpt_table

    /* PD[0..511] -> 512 x 2 MiB identity-mapped pages (1 GiB, Present | RW | PS) */
    xorl %ecx, %ecx
.map_pd:
    movl %ecx, %eax
    shll $21, %eax
    orl $0x83, %eax
    movl %eax, pd_table(,%ecx,8)
    movl $0, pd_table+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pd

    /* Load CR3 with PML4 */
    movl $pml4_table, %eax
    movl %eax, %cr3

    /* Enable PAE in CR4 */
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    /* Enable Long Mode (LME) in IA32_EFER MSR (0xC0000080) */
    movl $0xC0000080, %ecx
    rdmsr
    orl $(1 << 8), %eax
    wrmsr

    /* Enable Paging in CR0 */
    movl %cr0, %eax
    orl $(1 << 31), %eax
    movl %eax, %cr0

    /* Load 64-bit GDT and far-jump into 64-bit long mode */
    lgdt gdt64_ptr
    ljmp $0x08, $_start64

.code64
_start64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    movabsq $stack_top, %rsp
    xorq %rbp, %rbp

    call kentry_x86_64

.halt_loop:
    cli
    hlt
    jmp .halt_loop
