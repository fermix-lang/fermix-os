/* Temporary freestanding bridge for Stage-1 emitted C23.
 * TODO(fermix-lang/fermix#32): delete once `fermix1 --freestanding` and
 * pluggable `fermix_trap` hooks land in the compiler.
 */
#ifndef FERMIX_OS_FREESTANDING_STDIO_H
#define FERMIX_OS_FREESTANDING_STDIO_H

typedef int FILE;
#define stderr ((FILE *)0)

extern void fermix_os_serial_write(const char *s);

static inline int fprintf(FILE *stream, const char *fmt, ...) {
    (void)stream;
    fermix_os_serial_write(fmt);
    return 0;
}

#endif
