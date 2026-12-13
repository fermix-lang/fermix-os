/* Temporary freestanding bridge for Stage-1 emitted C23.
 * TODO(fermix-lang/fermix#32): delete once `fermix1 --freestanding` and
 * pluggable `fermix_trap` hooks land in the compiler.
 */
#ifndef FERMIX_OS_FREESTANDING_STDLIB_H
#define FERMIX_OS_FREESTANDING_STDLIB_H

[[noreturn]] extern void fermix_os_panic(const char *msg);

[[noreturn]] static inline void abort(void) {
    fermix_os_panic("fermix_trap triggered in bare-metal kernel");
}

#endif
