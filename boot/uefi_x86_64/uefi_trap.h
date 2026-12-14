/* UEFI freestanding FMX_TRAP hook for Clang PE32+ builds. */
#ifndef FERMIX_UEFI_FMX_TRAP_H
#define FERMIX_UEFI_FMX_TRAP_H

__attribute__((noreturn)) extern void fermix_os_trap(int code);

#define FMX_TRAP(code) fermix_os_trap((int)(code))

#endif
