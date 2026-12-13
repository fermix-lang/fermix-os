/* Temporary freestanding bridge for Stage-1 emitted C23.
 * TODO(fermix-lang/fermix#32): delete once `fermix1 --freestanding` lands.
 */
#ifndef FERMIX_OS_FREESTANDING_STRING_H
#define FERMIX_OS_FREESTANDING_STRING_H

#include <stddef.h>

extern void *memset(void *dst, int c, size_t n);
extern void *memcpy(void *restrict dst, const void *restrict src, size_t n);

#endif
