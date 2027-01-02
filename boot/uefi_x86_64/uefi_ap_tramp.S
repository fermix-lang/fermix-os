/* Fermix OS UEFI x86_64 — Relocatable 16-bit -> 32-bit -> 64-bit AP Trampoline.
 *
 * Copied by BSP to a UEFI-allocated < 1 MiB page (`tramp_phys`, 4 KiB aligned).
 * BSP patches the 4-byte physical offsets marked by `uefi_ap_patch_*` symbols
 * before sending INIT-SIPI-SIPI (vector = tramp_phys >> 12).
 *
 * Mailbox at `tramp_phys + 0xF00`:
 *   +0xF00: uint64_t cr3        (BSP UEFI PML4 physical address, < 4 GiB)
 *   +0xF08: uint64_t stack_top  (dedicated 64-bit AP stack top)
 *   +0xF10: uint64_t entry_rip  (64-bit C entry `uefi_ap_entry(uint64_t slot)`)
 *   +0xF18: uint64_t cpu_slot   (MADT slot index 1..15)
 */

.section .rodata
.align 16
.global uefi_ap_tramp_start
.global uefi_ap_tramp_end
.global uefi_ap_patch_pm32_jmp
.global uefi_ap_patch_lm64_jmp
.global uefi_ap_patch_gdtr_base

.code16
uefi_ap_tramp_start:
    cli
    cld
    /* Set DS = CS so 16-bit loads relative to tramp_phys work directly.
     * Save linear trampoline base (CS << 4) in EBP for 32-bit mailbox CR3 lookup. */
    movw %cs, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movzwl %ax, %ebp
    shll $4, %ebp

    /* lgdtl (tramp_gdtr - uefi_ap_tramp_start) relative to DS (= tramp_phys >> 4) */
    .byte 0x66, 0x0F, 0x01, 0x16
    .word (tramp_gdtr - uefi_ap_tramp_start)

    /* Enable Protected Mode (CR0.PE = 1) */
    movl %cr0, %eax
    orl $0x00000001, %eax
    movl %eax, %cr0

    /* Far jump 32-bit: ljmpl $0x08, $(tramp_phys + ap_pm32) */
    .byte 0x66, 0xEA
uefi_ap_patch_pm32_jmp:
    .long (ap_pm32 - uefi_ap_tramp_start)
    .word 0x0008

.code32
.align 4
ap_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* Load CR3 from mailbox +0xF00 using linear base in EBP. */
    movl 0xF00(%ebp), %eax
    movl %eax, %cr3

    /* Enable PAE (CR4.PAE = bit 5), OSFXSR (bit 9), and OSXMMEXCPT (bit 10) */
    movl %cr4, %eax
    orl $((1 << 5) | (1 << 9) | (1 << 10)), %eax
    movl %eax, %cr4

    /* Enable Long Mode (LME = bit 8) and NXE (bit 11) in IA32_EFER */
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Clear CR0.CD (bit 30), CR0.NW (bit 29), CR0.TS (bit 3), and CR0.EM (bit 2),
     * then enable Paging (CR0.PG = bit 31), Write Protect (CR0.WP = bit 16),
     * and Monitor Coprocessor (CR0.MP = bit 1) so SSE never #UD/#NM and AP runs cached. */
    movl %cr0, %eax
    andl $~((1 << 30) | (1 << 29) | (1 << 3) | (1 << 2)), %eax
    orl $((1 << 31) | (1 << 16) | (1 << 1)), %eax
    movl %eax, %cr0

    /* Far jump into 64-bit Long Mode (CS = 0x18) */
    .byte 0xEA
uefi_ap_patch_lm64_jmp:
    .long (ap_lm64 - uefi_ap_tramp_start)
    .word 0x0018

.code64
.align 8
ap_lm64:
    movw $0x20, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* Compute mailbox base (tramp_phys + 0xF00) via RIP-relative LEA. */
    leaq (uefi_ap_tramp_start + 0xF00)(%rip), %rbx
    movq 0x08(%rbx), %rsp
    andq $-16, %rsp
    subq $32, %rsp /* Microsoft x64 shadow space */
    xorq %rbp, %rbp

    /* Load RCX = cpu_slot (MS x64 first arg) from mailbox +0xF18 */
    movq 0x18(%rbx), %rcx

    /* Load RAX = entry_rip from mailbox +0xF10 and call */
    movq 0x10(%rbx), %rax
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
    .quad 0x00AF93000000FFFF /* 0x20: 64-bit long-mode data */
tramp_gdt_end:

tramp_gdtr:
    .word tramp_gdt_end - tramp_gdt - 1
uefi_ap_patch_gdtr_base:
    .long (tramp_gdt - uefi_ap_tramp_start)

uefi_ap_tramp_end:
