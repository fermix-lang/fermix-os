/* Fermix OS — Minimal x86_64 Hardware Abstraction Layer (COM1 UART + QEMU exit).
 *
 * Kept intentionally tiny until fermix-lang/fermix#32 delivers bare-metal
 * `raw(Asm)`, MMIO `volatile`, `--freestanding`, and pluggable `fermix_trap`.
 */

#include <stddef.h>
#include <stdint.h>

extern int64_t fermix_kmain(void);
extern int64_t fermix_os_total_frames(void);

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret = 0;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static void serial_init(void) {
    const uint16_t com1 = 0x3F8;
    outb(com1 + 1, 0x00); /* Disable interrupts */
    outb(com1 + 3, 0x80); /* Enable DLAB */
    outb(com1 + 0, 0x03); /* 38400 baud divisor low */
    outb(com1 + 1, 0x00); /* Divisor high */
    outb(com1 + 3, 0x03); /* 8N1 */
    outb(com1 + 2, 0xC7); /* Enable FIFO */
    outb(com1 + 4, 0x0B); /* IRQs enabled, RTS/DSR set */
}

static void serial_putc(char ch) {
    const uint16_t com1 = 0x3F8;
    while ((inb(com1 + 5) & 0x20U) == 0U) {
        __asm__ volatile("pause");
    }
    outb(com1, (uint8_t)ch);
}

void fermix_os_serial_write(const char *s) {
    if (s == nullptr) {
        return;
    }
    while (*s != '\0') {
        if (*s == '\n') {
            serial_putc('\r');
        }
        serial_putc(*s);
        s++;
    }
}

static void serial_write_hex64(uint64_t val) {
    static const char digits[16] = "0123456789abcdef";
    fermix_os_serial_write("0x");
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t nibble = (uint8_t)((val >> (uint32_t)shift) & 0xFU);
        if (nibble != 0U || started || shift == 0) {
            serial_putc(digits[nibble]);
            started = true;
        }
    }
}

static void serial_write_i64(int64_t val) {
    char buf[24];
    size_t idx = 0;
    uint64_t mag = 0;
    if (val < 0) {
        serial_putc('-');
        mag = (uint64_t)(-(val + 1)) + 1ULL;
    } else {
        mag = (uint64_t)val;
    }
    if (mag == 0ULL) {
        serial_putc('0');
        return;
    }
    while (mag > 0ULL && idx < sizeof(buf)) {
        buf[idx++] = (char)('0' + (mag % 10ULL));
        mag /= 10ULL;
    }
    while (idx > 0) {
        serial_putc(buf[--idx]);
    }
}

[[noreturn]] static void qemu_debug_exit(uint8_t code) {
    /* QEMU isa-debug-exit at 0xF4 exits with ((code << 1) | 1). */
    outb(0xF4, code);
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

[[noreturn]] void fermix_os_panic(const char *msg) {
    fermix_os_serial_write("[fermix-os] PANIC: ");
    fermix_os_serial_write(msg != nullptr ? msg : "unknown trap");
    fermix_os_serial_write("\n");
    qemu_debug_exit(0x11);
}

/* Freestanding memory primitives required by GCC under -ffreestanding -nostdlib. */
void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t)c;
    }
    return dst;
}

void *memcpy(void *restrict dst, const void *restrict src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void kentry_x86_64(void) {
    serial_init();
    fermix_os_serial_write("[fermix-os] x86_64 long mode active\n");

    int64_t total_frames = fermix_os_total_frames();
    int64_t result = fermix_kmain();

    if (result == 0x464D5830LL) {
        fermix_os_serial_write("[fermix-os] boot ok | fermix_kmain=");
        serial_write_hex64((uint64_t)result);
        fermix_os_serial_write(" | frames=");
        serial_write_i64(total_frames);
        fermix_os_serial_write(" PASS\n");
        qemu_debug_exit(0x10); /* Exit status = 33 */
    }

    fermix_os_serial_write("[fermix-os] kmain FAILED with code ");
    serial_write_i64(result);
    fermix_os_serial_write("\n");
    qemu_debug_exit(0x11); /* Exit status = 35 */
}
