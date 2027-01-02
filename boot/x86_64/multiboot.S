/* Fermix OS — Minimal Multiboot1 -> x86_64 Long Mode Trampoline.
 *
 * Preserves Multiboot1 magic (EAX) and multiboot_info_t physical address (EBX),
 * sets up bootstrap 2 MiB identity-mapped page tables (first 1 GiB), enables
 * PAE + IA32_EFER.{LME,NXE} + Paging, loads a bootstrap 64-bit GDT, and
 * transfers control to `kentry_x86_64(mb_magic, mb_info_addr)` in long mode.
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
.global stack_bottom
.global stack_top
stack_bottom:
    .skip 262144
stack_top:

.align 16
.global ist1_stack_bottom
.global ist1_stack_top
ist1_stack_bottom:
    .skip 16384
ist1_stack_top:

.section .rodata
.align 8
gdt64:
    .quad 0x0000000000000000 /* Null descriptor */
    .quad 0x00AF9A000000FFFF /* 0x08: 64-bit kernel code segment */
    .quad 0x00CF92000000FFFF /* 0x10: 64-bit kernel data segment (L=0) */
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

    /* Preserve Multiboot1 magic (EAX -> ESI) and info pointer (EBX -> EBP). */
    movl %eax, %esi
    movl %ebx, %ebp

    /* Zero PML4 and PDPT tables (2 * 4096 bytes); .map_pd overwrites all 512 PD entries. */
    cld
    movl $pml4_table, %edi
    xorl %eax, %eax
    movl $(4096 * 2 / 4), %ecx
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

    /* Enable Long Mode (LME, bit 8) and No-Execute (NXE, bit 11) in IA32_EFER */
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16) */
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16)), %eax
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

    /* Pass Multiboot1 magic (EDI) and info physical address (ESI) to C HAL. */
    movl %esi, %edi
    movl %ebp, %esi
    xorq %rbp, %rbp

    call kentry_x86_64

.halt_loop:
    cli
    hlt
    jmp .halt_loop
