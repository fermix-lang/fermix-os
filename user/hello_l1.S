/* Fermix OS (Issue #23 · L1) — Minimal static x86_64 ELF64 Ring-3 userland binary.
 * Built with `gcc -nostdlib -static -fno-pie -no-pie` and packed into `core.fmxpkg`
 * at `bin/hello_l1.elf` for end-to-end @assets -> elf64.fmx -> Ring-3 execution.
 *
 * Fermix OS Ring-3 Syscall ABI (x86_64 SYSCALL/SYSRET):
 *   SYS_WRITE: rax=5,  rdi=fd (1=stdout), rsi=buf_ptr, rdx=len -> bytes written
 *   SYS_EXIT:  rax=60, rdi=exit_code
 */

.section .text
.global _start
_start:
    /* write(1, msg, msg_end - msg) */
    movl $5, %eax
    movl $1, %edi
    leaq msg(%rip), %rsi
    movl $(msg_end - msg), %edx
    syscall

    /* exit(0) */
    movl $60, %eax
    xorl %edi, %edi
    syscall
    ud2

.section .rodata
msg:
    .ascii "hello from Fermix OS L1 Ring-3 ELF64\n"
msg_end:
