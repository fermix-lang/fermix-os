/* Bare-metal FMX_TRAP hook overriding the default freestanding trap macro
 * emitted by `fermix1 emit --lib --profile=freestanding`.
 */
#ifndef FERMIX_OS_FMX_TRAP_H
#define FERMIX_OS_FMX_TRAP_H

[[noreturn]] extern void fermix_os_trap(int code);

#define FMX_TRAP(code) fermix_os_trap((int)(code))

#endif
