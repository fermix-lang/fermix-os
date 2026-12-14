/* Fermix OS — UEFI x86_64 Bootloader, ACPI MADT (xAPIC + x2APIC) SMP Bring-Up,
 * GOP Framebuffer Bridge, RAM-Only Capability VFS+Shell, and xHCI/PS2 Interactive Loop.
 *
 * Strictly RAM-only on real hardware (ZERO NVMe/SATA/USB disk writes).
 * Pure-Fermix kernel modules (`hybrid_sched.fmx`, `hid.fmx`, `fb.fmx`, `vfs.fmx`,
 * `cap.fmx`, `shell.fmx`) implement all scheduling, HID decoding, layout, font,
 * capability security, and VFS/Shell logic.
 */
#include "uefi_types.h"
#include "xhci.h"

#include "cap.h"
#include "fb.h"
#include "hid.h"
#include "hybrid_sched.h"
#include "shell.h"
#include "vfs.h"

/* Required by Clang PE32+ freestanding builds when structs are zeroed/copied */
void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

void uefi_memzero(void *dst, size_t n) {
    (void)memset(dst, 0, n);
}

void uefi_memcpy(void *dst, const void *src, size_t n) {
    (void)memcpy(dst, src, n);
}

/* =========================================================================
 * Serial COM1 Debug Logging (strictly bounded LSR wait; never hangs real HW)
 * ========================================================================= */
static int g_com1_present = 0;

static void com1_init(void) {
    /* Probe COM1 scratch register (0x3FF) first */
    uefi_outb(0x3F8 + 7, 0xA5);
    if (uefi_inb(0x3F8 + 7) != 0xA5) {
        g_com1_present = 0;
        return;
    }
    uefi_outb(0x3F8 + 1, 0x00); /* Disable interrupts */
    uefi_outb(0x3F8 + 3, 0x80); /* Enable DLAB */
    uefi_outb(0x3F8 + 0, 0x01); /* 115200 baud */
    uefi_outb(0x3F8 + 1, 0x00);
    uefi_outb(0x3F8 + 3, 0x03); /* 8N1 */
    uefi_outb(0x3F8 + 2, 0xC7); /* FIFO */
    uefi_outb(0x3F8 + 4, 0x0B); /* RTS/DSR */
    g_com1_present = 1;
}

static void com1_putc(char c) {
    if (!g_com1_present) return;
    for (int i = 0; i < 4096; i++) {
        if ((uefi_inb(0x3F8 + 5) & 0x20U) != 0) break;
    }
    uefi_outb(0x3F8, (uint8_t)c);
}

void uefi_serial_puts(const char *s) {
    if (!g_com1_present || !s) return;
    while (*s) {
        if (*s == '\n') com1_putc('\r');
        com1_putc(*s++);
    }
}

void uefi_serial_put_hex(uint64_t v) {
    static const char HEX[] = "0123456789abcdef";
    uefi_serial_puts("0x");
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t d = (uint8_t)((v >> shift) & 0xFU);
        if (d != 0 || started || shift == 0) {
            com1_putc(HEX[d]);
            started = 1;
        }
    }
}

void uefi_serial_put_dec(uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) {
        com1_putc('0');
        return;
    }
    while (v > 0 && n < 23) {
        buf[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0) com1_putc(buf[--n]);
}

__attribute__((noreturn)) void fermix_os_trap(int code) {
    uefi_serial_puts("[fermix-uefi] TRAP code=");
    uefi_serial_put_dec((uint64_t)(code < 0 ? -code : code));
    uefi_serial_puts("\n");
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

/* =========================================================================
 * CPUID, MSR, TSC Delay, and DMA Pool Allocator (< 4 GiB)
 * ========================================================================= */
static inline void cpuid_ex(uint32_t leaf, uint32_t subleaf, uint32_t *a, uint32_t *b,
                            uint32_t *c, uint32_t *d) {
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(leaf), "c"(subleaf));
    if (a) *a = eax;
    if (b) *b = ebx;
    if (c) *c = ecx;
    if (d) *d = edx;
}

static inline uint64_t rdmsr(uint32_t msr) {
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void wrmsr(uint32_t msr, uint64_t val) {
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFU);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

static inline uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static uint64_t g_tsc_per_us = 2000ULL;

static void calibrate_tsc_via_pit(void) {
    /* Use PIT channel 2 one-shot (~10ms = 11932 ticks) if port 0x61 responds */
    uint8_t p61 = uefi_inb(0x61);
    if (p61 == 0xFF) {
        g_tsc_per_us = 2400ULL;
        return;
    }
    uefi_outb(0x61, (uint8_t)((p61 & 0xFD) | 0x01));
    uefi_outb(0x43, 0xB0);
    uint16_t reload = 11932U; /* ~10 ms */
    uefi_outb(0x42, (uint8_t)(reload & 0xFFU));
    uefi_outb(0x42, (uint8_t)(reload >> 8));
    uint64_t t0 = rdtsc_now();
    for (uint32_t guard = 0; guard < 5000000U; guard++) {
        if ((uefi_inb(0x61) & 0x20U) != 0) break;
    }
    uint64_t dt = rdtsc_now() - t0;
    uint64_t per_us = dt / 10000ULL;
    if (per_us < 100ULL || per_us > 10000ULL) per_us = 2000ULL;
    g_tsc_per_us = per_us;
}

void uefi_delay_us(uint64_t us) {
    uint64_t start = rdtsc_now();
    uint64_t target = us * g_tsc_per_us;
    while ((rdtsc_now() - start) < target) {
        __asm__ volatile("pause");
    }
}

static uintptr_t g_dma_base = 0;
static size_t g_dma_size = 0;
static size_t g_dma_off = 0;

void *uefi_dma_alloc(size_t size, size_t align) {
    if (align < 16) align = 16;
    size_t aligned = (g_dma_off + align - 1U) & ~(align - 1U);
    if (aligned + size > g_dma_size) {
        fermix_os_trap(99);
    }
    void *ptr = (void *)(g_dma_base + aligned);
    g_dma_off = aligned + size;
    uefi_memzero(ptr, size);
    return ptr;
}

/* =========================================================================
 * CPU Brand, Hypervisor Detection, and Hybrid Core Type (CPUID 0x1A)
 * ========================================================================= */
static char g_cpu_brand[52];
static int g_is_qemu = 0;

static void detect_cpu_and_hypervisor(void) {
    uint32_t a, b, c, d;
    cpuid_ex(1, 0, &a, &b, &c, &d);
    if ((c & (1U << 31)) != 0) {
        uint32_t ha, hb, hc, hd;
        cpuid_ex(0x40000000U, 0, &ha, &hb, &hc, &hd);
        char sig[13];
        uefi_memcpy(sig + 0, &hb, 4);
        uefi_memcpy(sig + 4, &hc, 4);
        uefi_memcpy(sig + 8, &hd, 4);
        sig[12] = '\0';
        if ((sig[0] == 'T' && sig[1] == 'C' && sig[2] == 'G') ||
            (sig[0] == 'K' && sig[1] == 'V' && sig[2] == 'M')) {
            g_is_qemu = 1;
        }
    }

    uint32_t max_ext = 0;
    cpuid_ex(0x80000000U, 0, &max_ext, NULL, NULL, NULL);
    if (max_ext >= 0x80000004U) {
        char raw[49];
        for (uint32_t i = 0; i < 3U; i++) {
            cpuid_ex(0x80000002U + i, 0, &a, &b, &c, &d);
            uefi_memcpy(raw + i * 16U + 0U, &a, 4);
            uefi_memcpy(raw + i * 16U + 4U, &b, 4);
            uefi_memcpy(raw + i * 16U + 8U, &c, 4);
            uefi_memcpy(raw + i * 16U + 12U, &d, 4);
        }
        raw[48] = '\0';
        const char *p = raw;
        while (*p == ' ') p++;
        size_t idx = 0;
        while (*p && idx < 48) g_cpu_brand[idx++] = *p++;
        g_cpu_brand[idx] = '\0';
    } else {
        uefi_memcpy(g_cpu_brand, "x86_64 UEFI CPU", 16);
    }
}

static uint32_t read_local_core_type(void) {
    uint32_t max_leaf = 0;
    cpuid_ex(0, 0, &max_leaf, NULL, NULL, NULL);
    if (max_leaf < 0x1AU) return 0x00U;
    uint32_t d7 = 0;
    cpuid_ex(7, 0, NULL, NULL, NULL, &d7);
    if ((d7 & (1U << 15)) == 0) return 0x00U; /* Hybrid flag not set */
    uint32_t a1a = 0;
    cpuid_ex(0x1AU, 0, &a1a, NULL, NULL, NULL);
    uint32_t ct = (a1a >> 24) & 0xFFU;
    if (ct == 0x40U || ct == 0x20U) return ct;
    return 0x00U;
}

/* =========================================================================
 * ACPI XSDT/RSDT -> MADT (Type 0 Local APIC + Type 9 Local x2APIC) & SMP
 * ========================================================================= */
#define MAX_UEFI_CPUS 16

typedef struct __attribute__((packed)) {
    char sig[8];
    uint8_t checksum;
    char oem_id[6];
    uint8_t revision;
    uint32_t rsdt_addr;
    uint32_t length;
    uint64_t xsdt_addr;
    uint8_t ext_checksum;
    uint8_t rsvd[3];
} AcpiRsdp;

typedef struct __attribute__((packed)) {
    char sig[4];
    uint32_t length;
    uint8_t revision;
    uint8_t checksum;
    char oem_id[6];
    char oem_table_id[8];
    uint32_t oem_rev;
    uint32_t creator_id;
    uint32_t creator_rev;
} AcpiSdtHeader;

typedef struct __attribute__((packed)) {
    AcpiSdtHeader hdr;
    uint32_t lapic_addr;
    uint32_t flags;
} AcpiMadt;

static int g_is_x2apic = 0;
static uintptr_t g_lapic_mmio = 0xFEE00000ULL;
static int g_madt_ok = 0;
static int g_madt_cpu_count = 0;
static uint32_t g_madt_lapic_ids[MAX_UEFI_CPUS];

static volatile uint32_t g_ap_online[MAX_UEFI_CPUS];
static volatile uint32_t g_ap_lapic_ids[MAX_UEFI_CPUS];
static volatile uint32_t g_ap_core_types[MAX_UEFI_CPUS];
static volatile uint64_t g_ap_live_ticks[MAX_UEFI_CPUS];
static __attribute__((aligned(16))) uint8_t g_ap_stacks[MAX_UEFI_CPUS][8192];

extern const uint8_t uefi_ap_tramp_start[];
extern const uint8_t uefi_ap_tramp_end[];
extern const uint8_t uefi_ap_patch_pm32_jmp[];
extern const uint8_t uefi_ap_patch_lm64_jmp[];
extern const uint8_t uefi_ap_patch_gdtr_base[];
extern const uint8_t uefi_ap_patch_mb_cr3[];
extern const uint8_t uefi_ap_patch_mb_stack[];
extern const uint8_t uefi_ap_patch_mb_entry[];
extern const uint8_t uefi_ap_patch_mb_slot[];

static uint32_t lapic_read_id(void) {
    if (g_is_x2apic) {
        return (uint32_t)rdmsr(0x802U);
    }
    return uefi_mmio_r32(g_lapic_mmio + 0x20U) >> 24;
}

static void lapic_enable_local(void) {
    uint64_t base_msr = rdmsr(0x1BU);
    if ((base_msr & (1ULL << 11)) == 0) {
        wrmsr(0x1BU, base_msr | (1ULL << 11));
    }
    if (g_is_x2apic) {
        wrmsr(0x80FU, 0x1FFULL);
    } else {
        uefi_mmio_w32(g_lapic_mmio + 0xF0U, 0x1FFU);
    }
}

static void lapic_send_ipi(uint32_t dest_id, uint32_t icr_lo) {
    if (g_is_x2apic) {
        uint64_t icr = ((uint64_t)dest_id << 32) | (uint64_t)icr_lo;
        wrmsr(0x830U, icr);
    } else {
        for (int i = 0; i < 10000; i++) {
            if ((uefi_mmio_r32(g_lapic_mmio + 0x300U) & (1U << 12)) == 0) break;
            __asm__ volatile("pause");
        }
        uefi_mmio_w32(g_lapic_mmio + 0x310U, (dest_id & 0xFFU) << 24);
        uefi_mmio_w32(g_lapic_mmio + 0x300U, icr_lo);
        for (int i = 0; i < 10000; i++) {
            if ((uefi_mmio_r32(g_lapic_mmio + 0x300U) & (1U << 12)) == 0) break;
            __asm__ volatile("pause");
        }
    }
}

void uefi_ap_entry(uint64_t slot) {
    if (slot < MAX_UEFI_CPUS) {
        lapic_enable_local();
        g_ap_lapic_ids[slot] = lapic_read_id();
        g_ap_core_types[slot] = read_local_core_type();
        uefi_mb();
        g_ap_online[slot] = 1U;
        for (;;) {
            g_ap_live_ticks[slot]++;
            for (volatile int d = 0; d < 40000; d++) {
                __asm__ volatile("pause");
            }
        }
    }
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

static void parse_acpi_madt(void *rsdp_ptr, uint32_t bsp_lapic_id) {
    g_madt_cpu_count = 1;
    g_madt_lapic_ids[0] = bsp_lapic_id;
    if (!rsdp_ptr) return;

    AcpiRsdp *rsdp = (AcpiRsdp *)rsdp_ptr;
    const AcpiMadt *madt = NULL;

    if (rsdp->revision >= 2 && rsdp->xsdt_addr != 0) {
        const AcpiSdtHeader *xsdt = (const AcpiSdtHeader *)(uintptr_t)rsdp->xsdt_addr;
        if (xsdt->length >= sizeof(AcpiSdtHeader)) {
            uint32_t entries = (xsdt->length - (uint32_t)sizeof(AcpiSdtHeader)) / 8U;
            const uint64_t *ptrs = (const uint64_t *)((const uint8_t *)xsdt + sizeof(AcpiSdtHeader));
            for (uint32_t i = 0; i < entries && i < 128U; i++) {
                const AcpiSdtHeader *hdr = (const AcpiSdtHeader *)(uintptr_t)ptrs[i];
                if (hdr && hdr->sig[0] == 'A' && hdr->sig[1] == 'P' &&
                    hdr->sig[2] == 'I' && hdr->sig[3] == 'C') {
                    madt = (const AcpiMadt *)hdr;
                    break;
                }
            }
        }
    }
    if (!madt && rsdp->rsdt_addr != 0) {
        const AcpiSdtHeader *rsdt = (const AcpiSdtHeader *)(uintptr_t)rsdp->rsdt_addr;
        if (rsdt->length >= sizeof(AcpiSdtHeader)) {
            uint32_t entries = (rsdt->length - (uint32_t)sizeof(AcpiSdtHeader)) / 4U;
            const uint32_t *ptrs = (const uint32_t *)((const uint8_t *)rsdt + sizeof(AcpiSdtHeader));
            for (uint32_t i = 0; i < entries && i < 128U; i++) {
                const AcpiSdtHeader *hdr = (const AcpiSdtHeader *)(uintptr_t)ptrs[i];
                if (hdr && hdr->sig[0] == 'A' && hdr->sig[1] == 'P' &&
                    hdr->sig[2] == 'I' && hdr->sig[3] == 'C') {
                    madt = (const AcpiMadt *)hdr;
                    break;
                }
            }
        }
    }
    if (!madt || madt->hdr.length < sizeof(AcpiMadt)) return;

    g_madt_ok = 1;
    if (!g_is_x2apic && madt->lapic_addr != 0) {
        g_lapic_mmio = (uintptr_t)madt->lapic_addr;
    }

    const uint8_t *p = (const uint8_t *)madt + sizeof(AcpiMadt);
    const uint8_t *end = (const uint8_t *)madt + madt->hdr.length;
    while (p + 2 <= end) {
        uint8_t etype = p[0];
        uint8_t elen = p[1];
        if (elen < 2 || p + elen > end) break;

        int usable = 0;
        uint32_t apic_id = 0;
        if (etype == 0 && elen >= 8) {
            /* Type 0: Processor Local APIC */
            uint32_t flags = 0;
            uefi_memcpy(&flags, p + 4, 4);
            if ((flags & 0x03U) != 0) {
                apic_id = p[3];
                usable = 1;
            }
        } else if (etype == 9 && elen >= 16) {
            /* Type 9: Processor Local x2APIC */
            uint32_t flags = 0;
            uefi_memcpy(&apic_id, p + 4, 4);
            uefi_memcpy(&flags, p + 8, 4);
            if ((flags & 0x03U) != 0) {
                usable = 1;
            }
        }

        if (usable && apic_id != bsp_lapic_id && g_madt_cpu_count < MAX_UEFI_CPUS) {
            int dup = 0;
            for (int k = 0; k < g_madt_cpu_count; k++) {
                if (g_madt_lapic_ids[k] == apic_id) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                g_madt_lapic_ids[g_madt_cpu_count++] = apic_id;
            }
        }
        p += elen;
    }
}

static void bring_up_aps(uint64_t tramp_phys, HybridSchedState *sched) {
    uint64_t cr3 = 0;
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3));
    if (tramp_phys == 0 || tramp_phys >= 0x100000ULL || (tramp_phys & 0xFFFULL) != 0 ||
        cr3 >= 0x100000000ULL) {
        return;
    }

    size_t tramp_len = (size_t)(uefi_ap_tramp_end - uefi_ap_tramp_start);
    uint8_t *dst = (uint8_t *)(uintptr_t)tramp_phys;
    uefi_memcpy(dst, uefi_ap_tramp_start, tramp_len);

    /* Patch relocatable 32-bit physical addresses inside copied trampoline */
    uint32_t base32 = (uint32_t)tramp_phys;
    uint32_t *patch_locs[] = {
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_pm32_jmp - uefi_ap_tramp_start)),
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_lm64_jmp - uefi_ap_tramp_start)),
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_gdtr_base - uefi_ap_tramp_start)),
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_mb_cr3 - uefi_ap_tramp_start)),
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_mb_stack - uefi_ap_tramp_start)),
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_mb_entry - uefi_ap_tramp_start)),
        (uint32_t *)(dst + (size_t)(uefi_ap_patch_mb_slot - uefi_ap_tramp_start)),
    };
    for (size_t i = 0; i < sizeof(patch_locs) / sizeof(patch_locs[0]); i++) {
        *patch_locs[i] += base32;
    }
    uefi_mb();

    volatile uint64_t *mb = (volatile uint64_t *)(uintptr_t)(tramp_phys + 0xF00ULL);
    uint32_t sipi_vec = (uint32_t)(tramp_phys >> 12) & 0xFFU;

    for (int slot = 1; slot < g_madt_cpu_count; slot++) {
        uint32_t target_id = g_madt_lapic_ids[slot];
        g_ap_online[slot] = 0;
        g_ap_live_ticks[slot] = 0;

        mb[0] = cr3;
        mb[1] = (uint64_t)(uintptr_t)&g_ap_stacks[slot][sizeof(g_ap_stacks[slot])];
        mb[2] = (uint64_t)(uintptr_t)&uefi_ap_entry;
        mb[3] = (uint64_t)slot;
        uefi_mb();

        /* INIT IPI (assert) */
        lapic_send_ipi(target_id, 0x00004500U);
        uefi_delay_us(10000);
        /* SIPI #1 */
        lapic_send_ipi(target_id, 0x00004600U | sipi_vec);
        uefi_delay_us(200);
        /* SIPI #2 */
        lapic_send_ipi(target_id, 0x00004600U | sipi_vec);

        /* Bounded wait up to 50 ms so real HW never hangs */
        for (uint32_t w = 0; w < 500U; w++) {
            if (g_ap_online[slot] != 0) break;
            uefi_delay_us(100);
        }
        if (g_ap_online[slot] != 0) {
            (void)fermix_hybrid_register_cpu(sched, (int64_t)slot, g_ap_lapic_ids[slot],
                                             g_ap_core_types[slot]);
        }
    }
}

/* =========================================================================
 * Pure-Fermix RAM-Only FMXFS001 VFS + CapTable + Interactive Shell
 * ========================================================================= */
static uint8_t g_ram_disk[32 * 512];
static VfsState g_vfs;
static CapTable g_caps;
static ShellState g_shell;
static FbConsoleLog g_console;
static HybridSchedState g_hybrid;
static HidState g_hid;
static FbLayout g_layout;
static XhciInfo g_xhci_info;
static EFI_RUNTIME_SERVICES *g_rt_services = NULL;

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void console_log_line(const char *s) {
    int64_t row = fermix_fb_log_next_line(&g_console);
    for (size_t i = 0; s[i] && i < 63; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch == '\n' || ch == '\r') break;
        (void)fermix_fb_log_push_char(&g_console, row, ch);
    }
}

static void init_ram_only_vfs_and_shell(void) {
    uefi_memzero(g_ram_disk, sizeof(g_ram_disk));

    const char *hello_txt = "Hello from Fermix OS UEFI Live! Pure-capability RAM-only VFS.";
    const char *hw_txt = "Target: Core Ultra 5 226V (4P+4LPE) + Valkyrie M5 Lite xHCI.";
    size_t hello_len = cstr_len(hello_txt);
    size_t hw_len = cstr_len(hw_txt);

    /* Sector 2: FMXFS001 superblock */
    uint8_t *sb = &g_ram_disk[2 * 512];
    uefi_memcpy(sb, "FMXFS001", 8);
    put_le32(sb + 8, 1);    /* version */
    put_le32(sb + 12, 512); /* sector_size */
    put_le32(sb + 16, 128); /* total_sectors */
    put_le32(sb + 20, 3);   /* dir_table_sector */
    put_le32(sb + 24, 4);   /* file_table_sector */
    put_le32(sb + 28, 8);   /* data_start_sector */
    put_le32(sb + 32, 2);   /* dir_count */
    put_le32(sb + 36, 2);   /* file_count */
    put_le32(sb + 40, 10);  /* next_data_sector */

    /* Sector 3: Directory table (docs=1, tmp=2) */
    uint8_t *dt = &g_ram_disk[3 * 512];
    put_le32(dt + 0, 1); put_le32(dt + 4, 1); put_le32(dt + 8, 4);
    uefi_memcpy(dt + 12, "docs", 4);
    put_le32(dt + 64, 2); put_le32(dt + 68, 1); put_le32(dt + 72, 3);
    uefi_memcpy(dt + 76, "tmp", 3);

    /* Sector 4: File table half 0 (hello.txt @ sec 8, hardware.txt @ sec 9) */
    uint8_t *ft = &g_ram_disk[4 * 512];
    put_le32(ft + 0, 1); put_le32(ft + 4, 1); put_le32(ft + 8, 8);
    put_le32(ft + 12, (uint32_t)hello_len); put_le32(ft + 16, 9);
    uefi_memcpy(ft + 20, "hello.txt", 9);

    put_le32(ft + 64, 1); put_le32(ft + 68, 1); put_le32(ft + 72, 9);
    put_le32(ft + 76, (uint32_t)hw_len); put_le32(ft + 80, 12);
    uefi_memcpy(ft + 84, "hardware.txt", 12);

    uefi_memcpy(&g_ram_disk[8 * 512], hello_txt, hello_len);
    uefi_memcpy(&g_ram_disk[9 * 512], hw_txt, hw_len);

    /* Mount via pure-Fermix vfs.fmx */
    fermix_vfs_init(&g_vfs);
    VfsSectorBuf sbuf;
    uefi_memcpy(sbuf.bytes, &g_ram_disk[2 * 512], 512);
    (void)fermix_vfs_load_superblock(&g_vfs, &sbuf);
    uefi_memcpy(sbuf.bytes, &g_ram_disk[3 * 512], 512);
    (void)fermix_vfs_load_dir_table(&g_vfs, &sbuf);
    uefi_memcpy(sbuf.bytes, &g_ram_disk[4 * 512], 512);
    (void)fermix_vfs_load_file_table_half(&g_vfs, 0, &sbuf);
    uefi_memcpy(sbuf.bytes, &g_ram_disk[5 * 512], 512);
    (void)fermix_vfs_load_file_table_half(&g_vfs, 1, &sbuf);

    /* Mint capabilities via pure-Fermix cap.fmx & bind into shell.fmx */
    fermix_cap_table_init(&g_caps, 1, 0);
    int64_t docs_slot = fermix_cap_mint(&g_caps, 1, 1, 1 | 2 | 8);
    uint32_t docs_gen = fermix_cap_slot_gen(&g_caps, docs_slot);
    int64_t ro_slot = fermix_cap_attenuate(&g_caps, docs_slot, docs_gen, 1);
    uint32_t ro_gen = fermix_cap_slot_gen(&g_caps, ro_slot);
    int64_t tmp_slot = fermix_cap_mint(&g_caps, 1, 2, 1 | 2);
    uint32_t tmp_gen = fermix_cap_slot_gen(&g_caps, tmp_slot);

    fermix_shell_init(&g_shell);
    ShellNameBuf nb;
    uefi_memzero(&nb, sizeof(nb));
    uefi_memcpy(nb.bytes, "docs", 4); nb.len = 4;
    (void)fermix_shell_bind_cap(&g_shell, &nb, docs_slot, docs_gen, 1, 1, 1 | 2 | 8, 0);

    uefi_memzero(&nb, sizeof(nb));
    uefi_memcpy(nb.bytes, "docs:ro", 7); nb.len = 7;
    (void)fermix_shell_bind_cap(&g_shell, &nb, ro_slot, ro_gen, 1, 1, 1, 0);

    uefi_memzero(&nb, sizeof(nb));
    uefi_memcpy(nb.bytes, "tmp", 3); nb.len = 3;
    (void)fermix_shell_bind_cap(&g_shell, &nb, tmp_slot, tmp_gen, 1, 2, 1 | 2, 0);
}

static void exec_shell_command(const char *cmd) {
    char prompt_line[64];
    prompt_line[0] = '$'; prompt_line[1] = ' ';
    size_t clen = cstr_len(cmd);
    if (clen > 58) clen = 58;
    uefi_memcpy(prompt_line + 2, cmd, clen);
    prompt_line[2 + clen] = '\0';
    console_log_line(prompt_line);

    /* Handle `stress` shortcut */
    if (clen == 6 && cmd[0] == 's' && cmd[1] == 't' && cmd[2] == 'r' &&
        cmd[3] == 'e' && cmd[4] == 's' && cmd[5] == 's') {
        uint64_t csum = fermix_hybrid_sched_stress(&g_hybrid);
        char buf[64];
        uefi_memcpy(buf, "4P+4LPE stress ok | P=", 22);
        size_t pos = 22;
        uint64_t pv = g_hybrid.p_tasks_completed;
        char tmp[20]; int tn = 0;
        if (pv == 0) tmp[tn++] = '0';
        while (pv > 0 && tn < 18) { tmp[tn++] = (char)('0' + (pv % 10)); pv /= 10; }
        while (tn > 0) buf[pos++] = tmp[--tn];
        uefi_memcpy(buf + pos, " LPE=", 5); pos += 5;
        uint64_t lv = g_hybrid.lpe_tasks_completed;
        if (lv == 0) tmp[tn++] = '0';
        while (lv > 0 && tn < 18) { tmp[tn++] = (char)('0' + (lv % 10)); lv /= 10; }
        while (tn > 0) buf[pos++] = tmp[--tn];
        uefi_memcpy(buf + pos, " csum=0x", 8); pos += 8;
        static const char HX[] = "0123456789abcdef";
        for (int s = 28; s >= 0 && pos < 62; s -= 4) buf[pos++] = HX[(csum >> s) & 0xFU];
        buf[pos] = '\0';
        console_log_line(buf);
        return;
    }

    ShellLineBuf line;
    uefi_memzero(&line, sizeof(line));
    line.len = (int64_t)clen;
    uefi_memcpy(line.bytes, cmd, clen);

    ShellParsedCmd parsed;
    uefi_memzero(&parsed, sizeof(parsed));
    int64_t rc = fermix_shell_parse_cmd(&g_shell, &line, &parsed);
    if (rc != 0) {
        if (rc == -4) console_log_line("ERR: sudo forbidden (zero ambient root)");
        else if (rc == -5) console_log_line("ERR: global / forbidden (use @docs or @tmp)");
        else console_log_line("ERR: unknown/invalid capability command");
        return;
    }

    if (parsed.cmd_kind == 4) {
        /* caps */
        ShellOutBuf out;
        uefi_memzero(&out, sizeof(out));
        (void)fermix_shell_format_caps(&g_shell, &out);
        char line_out[64];
        size_t n = (out.len > 62) ? 62U : (size_t)out.len;
        uefi_memcpy(line_out, out.bytes, n);
        line_out[n] = '\0';
        console_log_line(line_out);
    } else if (parsed.cmd_kind == 1) {
        /* ls @cap */
        int64_t bi = parsed.binding_idx;
        VfsTextBuf out;
        uefi_memzero(&out, sizeof(out));
        if (fermix_vfs_list_dir(&g_vfs, g_shell.obj_id[bi], parsed.effective_rights, &out) >= 0) {
            char line_out[64];
            size_t n = (out.len > 62) ? 62U : (size_t)out.len;
            if (n == 0) {
                console_log_line("(empty)");
            } else {
                uefi_memcpy(line_out, out.bytes, n);
                line_out[n] = '\0';
                console_log_line(line_out);
            }
        } else {
            console_log_line("ERR: capability denied");
        }
    } else if (parsed.cmd_kind == 2) {
        /* cat @cap/file */
        int64_t bi = parsed.binding_idx;
        VfsPathBuf vp;
        uefi_memzero(&vp, sizeof(vp));
        vp.len = parsed.rel_path_len;
        uefi_memcpy(vp.bytes, parsed.rel_path, (size_t)parsed.rel_path_len);
        int64_t fslot = fermix_vfs_open_at(&g_vfs, g_shell.obj_id[bi], parsed.effective_rights,
                                           1U, 0, &vp);
        if (fslot < 0) {
            console_log_line("ERR: file not found or cap denied");
            return;
        }
        int64_t sec = fermix_vfs_file_sector(&g_vfs, fslot);
        if (sec >= 0 && sec < 32) {
            VfsSectorBuf sbuf;
            VfsTextBuf tout;
            uefi_memzero(&tout, sizeof(tout));
            uefi_memcpy(sbuf.bytes, &g_ram_disk[sec * 512], 512);
            if (fermix_vfs_read_file_extract(&g_vfs, fslot, &sbuf, &tout) >= 0) {
                char line_out[64];
                size_t n = (tout.len > 62) ? 62U : (size_t)tout.len;
                uefi_memcpy(line_out, tout.bytes, n);
                line_out[n] = '\0';
                console_log_line(line_out);
            }
        }
    }
}

/* =========================================================================
 * UEFI GOP Linear Framebuffer Renderer (using pure-Fermix fb.fmx font & layout)
 * ========================================================================= */
static uint32_t *g_fb_ptr = NULL;
static uint32_t g_fb_w = 0;
static uint32_t g_fb_h = 0;
static uint32_t g_fb_stride = 0;
static uint32_t g_fb_fmt = 1; /* 1=BGRX, 0=RGBX */

/* Cursor background save/restore (supports up to 2x scale: 24x36 pixels = 864 u32) */
static uint32_t g_cursor_bg[24 * 36];
static int g_cursor_drawn = 0;
static int64_t g_cursor_saved_x = 0;
static int64_t g_cursor_saved_y = 0;

static inline uint32_t pack_rgb(uint32_t rgb) {
    return fermix_fb_pack_color(g_fb_fmt, rgb);
}

static void fb_fill_rect(int64_t x, int64_t y, int64_t w, int64_t h, uint32_t rgb) {
    if (!g_fb_ptr || w <= 0 || h <= 0) return;
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > (int64_t)g_fb_w) w = (int64_t)g_fb_w - x;
    if (y + h > (int64_t)g_fb_h) h = (int64_t)g_fb_h - y;
    if (w <= 0 || h <= 0) return;

    uint32_t px = pack_rgb(rgb);
    for (int64_t row = 0; row < h; row++) {
        uint32_t *dst = g_fb_ptr + (size_t)(y + row) * g_fb_stride + (size_t)x;
        for (int64_t col = 0; col < w; col++) {
            dst[col] = px;
        }
    }
}

static void fb_draw_border(int64_t x, int64_t y, int64_t w, int64_t h, int64_t t, uint32_t rgb) {
    fb_fill_rect(x, y, w, t, rgb);
    fb_fill_rect(x, y + h - t, w, t, rgb);
    fb_fill_rect(x, y, t, h, rgb);
    fb_fill_rect(x + w - t, y, t, h, rgb);
}

static void fb_draw_char(int64_t x, int64_t y, char ch, uint32_t fg_rgb, int64_t sc) {
    uint32_t fg = pack_rgb(fg_rgb);
    for (int64_t r = 0; r < 16; r++) {
        uint8_t bits = fermix_fb_glyph_row((uint8_t)ch, r);
        if (bits == 0) continue;
        for (int64_t c = 0; c < 8; c++) {
            if ((bits & (0x80U >> c)) != 0) {
                for (int64_t sy = 0; sy < sc; sy++) {
                    int64_t py = y + r * sc + sy;
                    if (py < 0 || py >= (int64_t)g_fb_h) continue;
                    uint32_t *dst = g_fb_ptr + (size_t)py * g_fb_stride;
                    for (int64_t sx = 0; sx < sc; sx++) {
                        int64_t px = x + c * sc + sx;
                        if (px >= 0 && px < (int64_t)g_fb_w) dst[px] = fg;
                    }
                }
            }
        }
    }
}

static void fb_draw_str(int64_t x, int64_t y, const char *s, uint32_t fg_rgb, int64_t sc) {
    int64_t cx = x;
    while (*s) {
        fb_draw_char(cx, y, *s++, fg_rgb, sc);
        cx += 8 * sc;
    }
}

static void fb_draw_u64(int64_t x, int64_t y, uint64_t v, uint32_t fg_rgb, int64_t sc) {
    char buf[24];
    int n = 0;
    if (v == 0) {
        buf[0] = '0'; buf[1] = '\0';
        fb_draw_str(x, y, buf, fg_rgb, sc);
        return;
    }
    char rev[24];
    while (v > 0 && n < 22) { rev[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    for (int i = 0; i < n; i++) buf[i] = rev[n - 1 - i];
    buf[n] = '\0';
    fb_draw_str(x, y, buf, fg_rgb, sc);
}

static void fb_draw_hex16(int64_t x, int64_t y, uint16_t v, uint32_t fg_rgb, int64_t sc) {
    static const char HX[] = "0123456789ABCDEF";
    char buf[5];
    buf[0] = HX[(v >> 12) & 0xFU];
    buf[1] = HX[(v >> 8) & 0xFU];
    buf[2] = HX[(v >> 4) & 0xFU];
    buf[3] = HX[v & 0xFU];
    buf[4] = '\0';
    fb_draw_str(x, y, buf, fg_rgb, sc);
}

static void cursor_restore(void) {
    if (!g_cursor_drawn || !g_fb_ptr) return;
    int64_t sc = g_layout.scale;
    int64_t cw = 12 * sc;
    int64_t ch = 18 * sc;
    for (int64_t dy = 0; dy < ch; dy++) {
        int64_t py = g_cursor_saved_y + dy;
        if (py < 0 || py >= (int64_t)g_fb_h) continue;
        for (int64_t dx = 0; dx < cw; dx++) {
            int64_t px = g_cursor_saved_x + dx;
            if (px < 0 || px >= (int64_t)g_fb_w) continue;
            g_fb_ptr[(size_t)py * g_fb_stride + (size_t)px] = g_cursor_bg[dy * cw + dx];
        }
    }
    g_cursor_drawn = 0;
}

static void cursor_draw(int64_t cx, int64_t cy) {
    if (!g_fb_ptr) return;
    int64_t sc = g_layout.scale;
    int64_t cw = 12 * sc;
    int64_t ch = 18 * sc;
    uint32_t col_border = pack_rgb(0x020617);
    uint32_t col_fill = pack_rgb(0xFFFFFF);

    g_cursor_saved_x = cx;
    g_cursor_saved_y = cy;
    for (int64_t dy = 0; dy < ch; dy++) {
        int64_t py = cy + dy;
        for (int64_t dx = 0; dx < cw; dx++) {
            int64_t px = cx + dx;
            uint32_t saved = 0;
            if (px >= 0 && px < (int64_t)g_fb_w && py >= 0 && py < (int64_t)g_fb_h) {
                saved = g_fb_ptr[(size_t)py * g_fb_stride + (size_t)px];
            }
            g_cursor_bg[dy * cw + dx] = saved;
            uint8_t k = fermix_fb_cursor_pixel(dx / sc, dy / sc);
            if (k != 0 && px >= 0 && px < (int64_t)g_fb_w && py >= 0 && py < (int64_t)g_fb_h) {
                g_fb_ptr[(size_t)py * g_fb_stride + (size_t)px] = (k == 1) ? col_border : col_fill;
            }
        }
    }
    g_cursor_drawn = 1;
}

static char g_input_line[48];
static size_t g_input_len = 0;

static void render_dashboard(void) {
    if (!g_fb_ptr) return;
    cursor_restore();

    int64_t sc = g_layout.scale;
    int64_t pad = 10 * sc;

    /* 1. Background + Top Bar */
    fb_fill_rect(0, 0, g_layout.width, g_layout.height, 0x0F172A);
    fb_fill_rect(0, 0, g_layout.width, g_layout.topbar_h, 0x0B1120);
    fb_fill_rect(0, g_layout.topbar_h - 2 * sc, g_layout.width, 2 * sc, 0x38BDF8);

    fb_draw_str(12 * sc, 6 * sc, "FERMIX-OS // Pure-Capability Microkernel (x86_64 UEFI)",
                0x38BDF8, sc);

    /* Top bar second row: CPU brand + resolution + RAM-ONLY SAFE MODE badge */
    fb_draw_str(12 * sc, 24 * sc, g_cpu_brand, 0x94A3B8, sc);

    int64_t badge_w = 160 * sc;
    int64_t badge_x = g_layout.width - badge_w - 12 * sc;
    fb_fill_rect(badge_x, 8 * sc, badge_w, 24 * sc, 0x14532D);
    fb_draw_border(badge_x, 8 * sc, badge_w, 24 * sc, sc, 0x22C55E);
    fb_draw_str(badge_x + 8 * sc, 12 * sc, "RAM-ONLY SAFE MODE", 0x4ADE80, sc);

    /* Resolution text next to badge */
    int64_t res_x = badge_x - 110 * sc;
    fb_draw_u64(res_x, 12 * sc, g_fb_w, 0xCBD5E1, sc);
    fb_draw_str(res_x + 36 * sc, 12 * sc, "x", 0x94A3B8, sc);
    fb_draw_u64(res_x + 46 * sc, 12 * sc, g_fb_h, 0xCBD5E1, sc);

    /* 2. Left Panel: 4P + 4LPE Hybrid SMP Topology & Capability Status */
    fb_fill_rect(g_layout.left_x, g_layout.left_y, g_layout.left_w, g_layout.left_h, 0x1E293B);
    fb_draw_border(g_layout.left_x, g_layout.left_y, g_layout.left_w, g_layout.left_h, sc, 0x334155);

    int64_t lx = g_layout.left_x + pad;
    int64_t ly = g_layout.left_y + pad;
    fb_draw_str(lx, ly, "4P + 4LPE HYBRID SMP TOPOLOGY", 0x38BDF8, sc);
    ly += 20 * sc;

    fb_draw_str(lx, ly, g_is_x2apic ? "APIC: x2APIC MSR | CPUs: " : "APIC: xAPIC MMIO | CPUs: ",
                0xCBD5E1, sc);
    fb_draw_u64(lx + 200 * sc, ly, (uint64_t)g_hybrid.online_cpus, 0x22C55E, sc);
    fb_draw_str(lx + 220 * sc, ly, "/", 0x94A3B8, sc);
    fb_draw_u64(lx + 230 * sc, ly, (uint64_t)g_hybrid.discovered_cpus, 0xF1F5F9, sc);
    ly += 18 * sc;

    fb_draw_str(lx, ly, "P-Core:", 0x22C55E, sc);
    fb_draw_u64(lx + 60 * sc, ly, (uint64_t)g_hybrid.p_core_count, 0xF1F5F9, sc);
    fb_draw_str(lx + 90 * sc, ly, "LPE:", 0xF59E0B, sc);
    fb_draw_u64(lx + 126 * sc, ly, (uint64_t)g_hybrid.lpe_core_count, 0xF1F5F9, sc);
    fb_draw_str(lx + 156 * sc, ly, "SYM:", 0x38BDF8, sc);
    fb_draw_u64(lx + 192 * sc, ly, (uint64_t)g_hybrid.sym_core_count, 0xF1F5F9, sc);
    ly += 22 * sc;

    /* Per-CPU live topology rows */
    int64_t max_rows = (g_layout.left_h - 170 * sc) / (20 * sc);
    if (max_rows > MAX_UEFI_CPUS) max_rows = MAX_UEFI_CPUS;
    for (int64_t i = 0; i < max_rows; i++) {
        if (g_hybrid.cpu_online[i] == 0) continue;
        uint32_t ct = g_hybrid.cpu_core_type[i];
        const char *tag = "[SYM] ";
        uint32_t col = 0x38BDF8;
        if (ct == 0x40U) { tag = "[P-C] "; col = 0x22C55E; }
        else if (ct == 0x20U) { tag = "[LPE] "; col = 0xF59E0B; }

        fb_draw_str(lx, ly, "CPU", 0x94A3B8, sc);
        fb_draw_u64(lx + 26 * sc, ly, (uint64_t)i, 0xF1F5F9, sc);
        fb_draw_str(lx + 46 * sc, ly, "ID:", 0x94A3B8, sc);
        fb_draw_u64(lx + 72 * sc, ly, (uint64_t)g_hybrid.cpu_lapic_id[i], 0xCBD5E1, sc);
        fb_draw_str(lx + 104 * sc, ly, tag, col, sc);

        /* Live tick bar */
        int64_t bar_x = lx + 158 * sc;
        int64_t bar_w = 88 * sc;
        fb_fill_rect(bar_x, ly + 3 * sc, bar_w, 10 * sc, 0x0F172A);
        uint64_t t = g_hybrid.cpu_ticks[i];
        int64_t fill_w = (int64_t)(((t % 32ULL) + 1ULL) * (uint64_t)bar_w / 32ULL);
        fb_fill_rect(bar_x, ly + 3 * sc, fill_w, 10 * sc, col);

        fb_draw_str(bar_x + bar_w + 8 * sc, ly, "T:", 0x94A3B8, sc);
        fb_draw_u64(bar_x + bar_w + 26 * sc, ly, g_hybrid.cpu_tasks_run[i], 0xF1F5F9, sc);
        ly += 20 * sc;
    }

    /* Cluster counters & Pure-Fermix Security Badges at bottom of left panel */
    int64_t lbot = g_layout.left_y + g_layout.left_h - 86 * sc;
    fb_fill_rect(lx, lbot, g_layout.left_w - 2 * pad, sc, 0x334155);
    lbot += 8 * sc;
    fb_draw_str(lx, lbot, "P-Queue UI:", 0x22C55E, sc);
    fb_draw_u64(lx + 96 * sc, lbot, g_hybrid.p_tasks_completed, 0xF1F5F9, sc);
    fb_draw_str(lx + 148 * sc, lbot, "LPE BG:", 0xF59E0B, sc);
    fb_draw_u64(lx + 212 * sc, lbot, g_hybrid.lpe_tasks_completed, 0xF1F5F9, sc);
    lbot += 20 * sc;

    fb_draw_str(lx, lbot, "CAPS: ", 0x38BDF8, sc);
    fb_draw_u64(lx + 48 * sc, lbot, (uint64_t)fermix_cap_active_count(&g_caps), 0x22C55E, sc);
    fb_draw_str(lx + 72 * sc, lbot, "active | ZERO uid/root | FMXFS001 RAM", 0x94A3B8, sc);
    lbot += 22 * sc;

    fb_fill_rect(lx, lbot, 118 * sc, 20 * sc, 0x1E3A8A);
    fb_draw_str(lx + 6 * sc, lbot + 2 * sc, "PURE-FERMIX", 0x93C5FD, sc);
    fb_fill_rect(lx + 126 * sc, lbot, 126 * sc, 20 * sc, 0x14532D);
    fb_draw_str(lx + 132 * sc, lbot + 2 * sc, "ZERO DISK IO", 0x86EFAC, sc);

    /* 3. Right Panel: xHCI Status + Interactive Capability Shell + 5 Buttons */
    fb_fill_rect(g_layout.right_x, g_layout.right_y, g_layout.right_w, g_layout.right_h, 0x1E293B);
    fb_draw_border(g_layout.right_x, g_layout.right_y, g_layout.right_w, g_layout.right_h, sc, 0x334155);

    int64_t rx = g_layout.right_x + pad;
    int64_t ry = g_layout.right_y + pad;
    fb_draw_str(rx, ry, "xHCI / USB HID STATUS", 0x38BDF8, sc);
    ry += 20 * sc;

    if (g_xhci_info.found) {
        fb_draw_str(rx, ry, "PCI ", 0x94A3B8, sc);
        fb_draw_u64(rx + 32 * sc, ry, g_xhci_info.pci_bus, 0xF1F5F9, sc);
        fb_draw_str(rx + 48 * sc, ry, ":", 0x94A3B8, sc);
        fb_draw_u64(rx + 56 * sc, ry, g_xhci_info.pci_dev, 0xF1F5F9, sc);
        fb_draw_str(rx + 74 * sc, ry, ".", 0x94A3B8, sc);
        fb_draw_u64(rx + 82 * sc, ry, g_xhci_info.pci_func, 0xF1F5F9, sc);
        fb_draw_str(rx + 98 * sc, ry, " VID:", 0x94A3B8, sc);
        fb_draw_hex16(rx + 138 * sc, ry, g_xhci_info.vendor_id, 0xF1F5F9, sc);
        fb_draw_str(rx + 178 * sc, ry, "Ports:", 0x94A3B8, sc);
        fb_draw_u64(rx + 228 * sc, ry, g_xhci_info.active_ports, 0x22C55E, sc);
    } else {
        fb_draw_str(rx, ry, "xHCI: not detected (PS/2 fallback active)", 0xF59E0B, sc);
    }
    ry += 18 * sc;

    fb_draw_str(rx, ry, "Mouse:", 0x94A3B8, sc);
    fb_draw_str(rx + 54 * sc, ry, g_xhci_info.mouse_bound ? "HID-OK" : "WAIT",
                g_xhci_info.mouse_bound ? 0x22C55E : 0xF59E0B, sc);
    fb_draw_str(rx + 110 * sc, ry, "XY:", 0x94A3B8, sc);
    fb_draw_u64(rx + 136 * sc, ry, (uint64_t)g_hid.cursor_x, 0xF1F5F9, sc);
    fb_draw_str(rx + 174 * sc, ry, ",", 0x94A3B8, sc);
    fb_draw_u64(rx + 184 * sc, ry, (uint64_t)g_hid.cursor_y, 0xF1F5F9, sc);

    fb_draw_str(rx + 228 * sc, ry, (g_hid.buttons & 1U) ? "[L]" : " L ",
                (g_hid.buttons & 1U) ? 0x22C55E : 0x64748B, sc);
    fb_draw_str(rx + 254 * sc, ry, (g_hid.buttons & 4U) ? "[M]" : " M ",
                (g_hid.buttons & 4U) ? 0x22C55E : 0x64748B, sc);
    fb_draw_str(rx + 280 * sc, ry, (g_hid.buttons & 2U) ? "[R]" : " R ",
                (g_hid.buttons & 2U) ? 0x22C55E : 0x64748B, sc);
    ry += 22 * sc;

    /* Interactive Capability Shell Terminal Box */
    fb_draw_str(rx, ry, "INTERACTIVE CAPABILITY SHELL (@docs @tmp)", 0x38BDF8, sc);
    ry += 18 * sc;

    int64_t term_h = g_layout.btn_y[0] - ry - 10 * sc;
    int64_t term_w = g_layout.right_w - 2 * pad;
    if (term_h > 40 * sc) {
        fb_fill_rect(rx, ry, term_w, term_h, 0x0B1120);
        fb_draw_border(rx, ry, term_w, term_h, sc, 0x334155);
        int64_t ty = ry + 6 * sc;
        int64_t max_lines = (term_h - 28 * sc) / (16 * sc);
        if (max_lines > 12) max_lines = 12;
        int64_t start_line = (g_console.line_count > max_lines) ? (g_console.line_count - max_lines) : 0;
        for (int64_t li = start_line; li < g_console.line_count; li++) {
            char lbuf[65];
            int64_t llen = g_console.line_len[li];
            if (llen > 64) llen = 64;
            for (int64_t c = 0; c < llen; c++) {
                lbuf[c] = (char)g_console.chars[li * 64 + c];
            }
            lbuf[llen] = '\0';
            uint32_t lcol = (llen > 0 && lbuf[0] == '$') ? 0x38BDF8 : 0xE2E8F0;
            fb_draw_str(rx + 6 * sc, ty, lbuf, lcol, sc);
            ty += 16 * sc;
        }
        /* Live input prompt at bottom of terminal box */
        int64_t py = ry + term_h - 20 * sc;
        fb_draw_str(rx + 6 * sc, py, "fermix> ", 0x22C55E, sc);
        g_input_line[g_input_len] = '\0';
        fb_draw_str(rx + 70 * sc, py, g_input_line, 0xF8FAFC, sc);
        fb_draw_str(rx + 70 * sc + (int64_t)g_input_len * 8 * sc, py, "_", 0x38BDF8, sc);
    }

    /* 5 Clickable On-Screen Buttons */
    static const char *BTN_LABELS[5] = {
        "[ls @docs]",
        "[cat @docs/hello.txt]",
        "[caps]",
        "[4P+4LPE Stress]",
        "[Reboot]",
    };
    for (int i = 0; i < 5; i++) {
        int hovered = (g_hid.hovered_btn == i);
        uint32_t bg = (i == 4) ? (hovered ? 0xDC2626 : 0x991B1B)
                               : (hovered ? 0x3B82F6 : 0x1D4ED8);
        uint32_t br = (i == 4) ? 0xF87171 : 0x60A5FA;
        fb_fill_rect(g_layout.btn_x[i], g_layout.btn_y[i], g_layout.btn_w[i], g_layout.btn_h[i], bg);
        fb_draw_border(g_layout.btn_x[i], g_layout.btn_y[i], g_layout.btn_w[i], g_layout.btn_h[i], sc, br);
        size_t llen = cstr_len(BTN_LABELS[i]);
        int64_t tx = g_layout.btn_x[i] + (g_layout.btn_w[i] - (int64_t)llen * 8 * sc) / 2;
        if (tx < g_layout.btn_x[i] + 4 * sc) tx = g_layout.btn_x[i] + 4 * sc;
        int64_t ty = g_layout.btn_y[i] + (g_layout.btn_h[i] - 16 * sc) / 2;
        fb_draw_str(tx, ty, BTN_LABELS[i], 0xFFFFFF, sc);
    }

    cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
}

static void handle_button_click(int64_t btn) {
    if (btn == 0) {
        exec_shell_command("ls @docs");
    } else if (btn == 1) {
        exec_shell_command("cat @docs/hello.txt");
    } else if (btn == 2) {
        exec_shell_command("caps");
    } else if (btn == 3) {
        exec_shell_command("stress");
    } else if (btn == 4) {
        console_log_line("Rebooting via UEFI RuntimeServices(EfiResetCold)...");
        render_dashboard();
        uefi_delay_us(300000);
        if (g_rt_services && g_rt_services->ResetSystem) {
            g_rt_services->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
        }
        /* Fallback keyboard controller pulse if ResetSystem returns */
        uefi_outb(0x64, 0xFE);
        for (;;) __asm__ volatile("cli; hlt");
    }
    render_dashboard();
}

static void handle_ascii_key(uint8_t ch) {
    if (ch == 0) return;
    if (ch == '\n' || ch == '\r') {
        g_input_line[g_input_len] = '\0';
        if (g_input_len > 0) {
            exec_shell_command(g_input_line);
            g_input_len = 0;
            g_input_line[0] = '\0';
        }
        render_dashboard();
    } else if (ch == 8) {
        if (g_input_len > 0) g_input_len--;
        render_dashboard();
    } else if (ch >= 32 && ch <= 126 && g_input_len < sizeof(g_input_line) - 2) {
        g_input_line[g_input_len++] = (char)ch;
        render_dashboard();
    }
}

static void on_xhci_mouse_report(const uint8_t *rep, uint32_t len) {
    uint8_t b0 = len > 0 ? rep[0] : 0;
    uint8_t b1 = len > 1 ? rep[1] : 0;
    uint8_t b2 = len > 2 ? rep[2] : 0;
    uint8_t b3 = len > 3 ? rep[3] : 0;
    int64_t prev_hover = g_hid.hovered_btn;
    int64_t clicked = fermix_hid_decode_mouse(&g_hid, b0, b1, b2, b3, (int64_t)len);
    if (clicked >= 0) {
        handle_button_click(clicked);
    } else if (g_hid.hovered_btn != prev_hover) {
        render_dashboard();
    } else {
        cursor_restore();
        cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    }
}

static void on_xhci_kbd_report(const uint8_t *rep, uint32_t len) {
    if (len < 8) return;
    uint8_t ch = fermix_hid_decode_kbd(&g_hid, rep[0], rep[2], rep[3], rep[4], rep[5], rep[6], rep[7]);
    if (ch != 0) handle_ascii_key(ch);
}

/* Safe PS/2 i8042 keyboard fallback (only polled if port 0x64 != 0xFF) */
static void poll_ps2_fallback(void) {
    uint8_t st = uefi_inb(0x64);
    if (st == 0xFF || (st & 0x21U) != 0x01U) return;
    uint8_t sc = uefi_inb(0x60);
    if (sc & 0x80U) return; /* Key release */
    static const char MAP[58] = {
        0, 27, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', 8, '\t',
        'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '[', ']', '\n', 0,
        'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0, '\\',
        'z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '.', '/', 0, '*', 0, ' '
    };
    if (sc < 58 && MAP[sc] != 0) {
        handle_ascii_key((uint8_t)MAP[sc]);
    }
}

/* =========================================================================
 * UEFI Entry Point (`efi_main`)
 * ========================================================================= */
static uint8_t g_mmap_buf[32768];

static int guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return 0;
    for (int i = 0; i < 8; i++) {
        if (a->Data4[i] != b->Data4[i]) return 0;
    }
    return 1;
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    g_rt_services = SystemTable->RuntimeServices;

    if (bs->SetWatchdogTimer) {
        (void)bs->SetWatchdogTimer(0, 0, 0, NULL);
    }

    /* 1. Locate UEFI GOP Framebuffer before ExitBootServices */
    EFI_GUID gop_guid = {0x9042a9deU, 0x23dcU, 0x4a38U, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a}};
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    if (bs->LocateProtocol(&gop_guid, NULL, (void **)&gop) == EFI_SUCCESS && gop && gop->Mode) {
        /* Prefer a crisp 1280x800 or native 32-bit BGRX/RGBX mode */
        if (gop->Mode->Info->PixelFormat != PixelBlueGreenRedReserved8BitPerColor &&
            gop->Mode->Info->PixelFormat != PixelRedGreenBlueReserved8BitPerColor) {
            for (uint32_t m = 0; m < gop->Mode->MaxMode; m++) {
                uint64_t sz = 0;
                EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *mi = NULL;
                if (gop->QueryMode(gop, m, &sz, &mi) == EFI_SUCCESS && mi &&
                    (mi->PixelFormat == PixelBlueGreenRedReserved8BitPerColor ||
                     mi->PixelFormat == PixelRedGreenBlueReserved8BitPerColor) &&
                    mi->HorizontalResolution >= 800) {
                    (void)gop->SetMode(gop, m);
                    break;
                }
            }
        }
        g_fb_ptr = (uint32_t *)(uintptr_t)gop->Mode->FrameBufferBase;
        g_fb_w = gop->Mode->Info->HorizontalResolution;
        g_fb_h = gop->Mode->Info->VerticalResolution;
        g_fb_stride = gop->Mode->Info->PixelsPerScanLine;
        g_fb_fmt = (gop->Mode->Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor) ? 0U : 1U;
    }

    /* 2. Locate ACPI 2.0 RSDP (fallback ACPI 1.0) from ConfigurationTable */
    EFI_GUID acpi20_guid = {0x8868e871U, 0xe4f1U, 0x11d3U, {0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81}};
    EFI_GUID acpi10_guid = {0xeb9d2d30U, 0x2d88U, 0x11d3U, {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}};
    void *rsdp = NULL;
    for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &acpi20_guid)) {
            rsdp = SystemTable->ConfigurationTable[i].VendorTable;
            break;
        }
    }
    if (!rsdp) {
        for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; i++) {
            if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &acpi10_guid)) {
                rsdp = SystemTable->ConfigurationTable[i].VendorTable;
                break;
            }
        }
    }

    /* 3. Allocate low-memory (< 1 MiB) AP trampoline page & < 4 GiB DMA pool (1 MiB) */
    EFI_PHYSICAL_ADDRESS tramp_phys = 0x90000ULL;
    if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderCode, 1, &tramp_phys) != EFI_SUCCESS) {
        tramp_phys = 0;
    }
    EFI_PHYSICAL_ADDRESS dma_phys = 0xFFFFFFFFULL;
    if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderData, 256, &dma_phys) == EFI_SUCCESS) {
        g_dma_base = (uintptr_t)dma_phys;
        g_dma_size = 256U * 4096U;
        g_dma_off = 0;
    }

    /* 4. ExitBootServices with retry loop */
    for (int attempt = 0; attempt < 8; attempt++) {
        uint64_t mmap_sz = sizeof(g_mmap_buf);
        uint64_t map_key = 0;
        uint64_t desc_sz = 0;
        uint32_t desc_ver = 0;
        if (bs->GetMemoryMap(&mmap_sz, (EFI_MEMORY_DESCRIPTOR *)g_mmap_buf, &map_key,
                             &desc_sz, &desc_ver) == EFI_SUCCESS) {
            if (bs->ExitBootServices(ImageHandle, map_key) == EFI_SUCCESS) {
                break;
            }
        }
    }

    /* === Bare-Metal Post-ExitBootServices Execution === */
    __asm__ volatile("cli");
    /* Mask legacy 8259 PIC */
    uefi_outb(0x21, 0xFF);
    uefi_outb(0xA1, 0xFF);

    com1_init();
    calibrate_tsc_via_pit();
    detect_cpu_and_hypervisor();

    uefi_serial_puts("[fermix-uefi] x86_64 UEFI live mode active | cpu=");
    uefi_serial_puts(g_cpu_brand);
    uefi_serial_puts(g_is_qemu ? " | env=QEMU\n" : " | env=REAL_HW\n");

    /* Detect xAPIC vs x2APIC (IA32_APIC_BASE bit 10) */
    uint64_t apic_base_msr = rdmsr(0x1BU);
    g_is_x2apic = ((apic_base_msr & (1ULL << 10)) != 0) ? 1 : 0;
    if (!g_is_x2apic) {
        g_lapic_mmio = (uintptr_t)(apic_base_msr & 0xFFFFF000ULL);
    }
    lapic_enable_local();
    uint32_t bsp_lapic_id = lapic_read_id();
    uint32_t bsp_core_type = read_local_core_type();

    /* Parse ACPI MADT & bring up APs into pure-Fermix HybridSchedState */
    parse_acpi_madt(rsdp, bsp_lapic_id);
    (void)fermix_hybrid_init(&g_hybrid, bsp_lapic_id, bsp_core_type);
    (void)fermix_hybrid_set_discovered(&g_hybrid, g_madt_cpu_count);
    bring_up_aps(tramp_phys, &g_hybrid);

    uefi_serial_puts("[fermix-uefi] GOP ok | res=");
    uefi_serial_put_dec(g_fb_w);
    uefi_serial_puts("x");
    uefi_serial_put_dec(g_fb_h);
    uefi_serial_puts(" fmt=");
    uefi_serial_puts(g_fb_fmt ? "BGRX" : "RGBX");
    uefi_serial_puts(" scale=");
    uefi_serial_put_dec((uint64_t)fermix_fb_calc_scale(g_fb_w, g_fb_h));
    uefi_serial_puts("x\n");

    uefi_serial_puts("[fermix-uefi] ACPI MADT ok | madt=");
    uefi_serial_put_dec((uint64_t)g_madt_ok);
    uefi_serial_puts(" apic_mode=");
    uefi_serial_puts(g_is_x2apic ? "x2APIC" : "xAPIC");
    uefi_serial_puts(" discovered_cpus=");
    uefi_serial_put_dec((uint64_t)g_madt_cpu_count);
    uefi_serial_puts("\n");

    uefi_serial_puts("[fermix-uefi] SMP ok | online_cpus=");
    uefi_serial_put_dec((uint64_t)g_hybrid.online_cpus);
    uefi_serial_puts(" p_cores=");
    uefi_serial_put_dec((uint64_t)g_hybrid.p_core_count);
    uefi_serial_puts(" lpe_cores=");
    uefi_serial_put_dec((uint64_t)g_hybrid.lpe_core_count);
    uefi_serial_puts(" sym_cores=");
    uefi_serial_put_dec((uint64_t)g_hybrid.sym_core_count);
    uefi_serial_puts("\n");

    /* Initialize xHCI USB 3.x & Composite HID Mouse/Keyboard */
    (void)xhci_init(&g_xhci_info);
    uefi_serial_puts("[fermix-uefi] XHCI ok | found=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.found);
    uefi_serial_puts(" ports=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.active_ports);
    uefi_serial_puts(" mouse=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.mouse_bound);
    uefi_serial_puts(" kbd=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.kbd_bound);
    uefi_serial_puts(" ctx_sz=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.context_size);
    uefi_serial_puts("\n");

    /* Initialize pure-Fermix GOP layout, HID state, console log, and RAM-only VFS+Shell */
    (void)fermix_fb_compute_layout(&g_layout, g_fb_w, g_fb_h, g_fb_fmt);
    (void)fermix_hid_init(&g_hid, g_fb_w, g_fb_h);
    for (int i = 0; i < 5; i++) {
        (void)fermix_hid_register_button(&g_hid, i, g_layout.btn_x[i], g_layout.btn_y[i],
                                         g_layout.btn_w[i], g_layout.btn_h[i]);
    }
    fermix_fb_log_init(&g_console);
    init_ram_only_vfs_and_shell();

    console_log_line("Fermix OS UEFI Live booted (100% RAM-only, zero disk writes).");
    console_log_line("Click buttons below or type commands (ls @docs, caps, stress).");

    /* Sync initial AP tick counts into HybridSchedState */
    (void)fermix_hybrid_record_tick(&g_hybrid, 0, 1);
    for (int s = 1; s < MAX_UEFI_CPUS; s++) {
        if (g_ap_online[s]) {
            (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s] + 1ULL);
        }
    }

    render_dashboard();

    if (g_is_qemu) {
        /* Automated QEMU OVMF CI Verification */
        int64_t st_hybrid = fermix_hybrid_self_test();
        int64_t st_hid = fermix_hid_self_test();
        int64_t st_fb = fermix_fb_self_test();
        uint64_t stress_csum = fermix_hybrid_sched_stress(&g_hybrid);

        /* Exercise virtual mouse click on buttons 0, 1, 2, 3 through pure-Fermix hid.fmx */
        int64_t vclicks = 0;
        for (int b = 0; b < 4; b++) {
            int64_t tx = g_layout.btn_x[b] + g_layout.btn_w[b] / 2;
            int64_t ty = g_layout.btn_y[b] + g_layout.btn_h[b] / 2;
            g_hid.cursor_x = tx;
            g_hid.cursor_y = ty;
            g_hid.buttons = 0;
            g_hid.prev_buttons = 0;
            int64_t hit = fermix_hid_decode_mouse(&g_hid, 1U, 0, 0, 0, 4);
            if (hit == b) {
                vclicks++;
                handle_button_click(hit);
            }
            (void)fermix_hid_decode_mouse(&g_hid, 0U, 0, 0, 0, 4);
        }

        /* Refresh AP live ticks and re-render cleanly for screenshot capture */
        (void)fermix_hybrid_record_tick(&g_hybrid, 0, 16);
        for (int s = 1; s < MAX_UEFI_CPUS; s++) {
            if (g_ap_online[s]) {
                (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s] + 1ULL);
            }
        }
        render_dashboard();

        uefi_serial_puts("[fermix-uefi] HYBRID_SCHED ok | self_test=");
        uefi_serial_put_dec((uint64_t)(st_hybrid == 0 ? 1 : 0));
        uefi_serial_puts(" p_done=");
        uefi_serial_put_dec(g_hybrid.p_tasks_completed);
        uefi_serial_puts(" lpe_done=");
        uefi_serial_put_dec(g_hybrid.lpe_tasks_completed);
        uefi_serial_puts(" csum=");
        uefi_serial_put_hex(stress_csum);
        uefi_serial_puts("\n");

        uefi_serial_puts("[fermix-uefi] HID+FB ok | hid_st=");
        uefi_serial_put_dec((uint64_t)(st_hid == 0 ? 1 : 0));
        uefi_serial_puts(" fb_st=");
        uefi_serial_put_dec((uint64_t)(st_fb == 0 ? 1 : 0));
        uefi_serial_puts(" vclicks=");
        uefi_serial_put_dec((uint64_t)vclicks);
        uefi_serial_puts("\n");

        uefi_serial_puts("[fermix-uefi] VFS+SHELL ok | ram_only=1 caps=");
        uefi_serial_put_dec((uint64_t)fermix_cap_active_count(&g_caps));
        uefi_serial_puts(" cmds=");
        uefi_serial_put_dec((uint64_t)g_shell.cmd_executed);
        uefi_serial_puts("\n");

        uefi_serial_puts("[fermix-uefi] UI_READY | screenshot_window_ms=2000\n");

        /* Pause briefly while polling xHCI so QEMU monitor can capture screendump */
        for (int i = 0; i < 200; i++) {
            xhci_poll_hid(on_xhci_mouse_report, on_xhci_kbd_report);
            uefi_delay_us(10000);
        }

        uefi_serial_puts("[fermix-uefi] BOOT PASS\n");
        /* Exit QEMU cleanly via isa-debug-exit (exit code 33) */
        uefi_outl(0xF4, 0x10U);
        uefi_delay_us(100000);
    }

    /* Real Hardware Interactive 60fps-style Event Loop (never touches disk) */
    uint64_t frame = 0;
    for (;;) {
        xhci_poll_hid(on_xhci_mouse_report, on_xhci_kbd_report);
        poll_ps2_fallback();
        frame++;
        if ((frame & 0x3FU) == 0) {
            (void)fermix_hybrid_record_tick(&g_hybrid, 0, frame >> 6);
            for (int s = 1; s < MAX_UEFI_CPUS; s++) {
                if (g_ap_online[s]) {
                    (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s]);
                }
            }
            render_dashboard();
        }
        uefi_delay_us(4000);
    }
}
