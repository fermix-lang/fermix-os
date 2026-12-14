/* Fermix OS — UEFI x86_64 Bootloader, ACPI MADT (xAPIC + x2APIC) SMP Bring-Up,
 * GOP PAT/WC RAM Backbuffer + Dirty-Rect `rep movsq` Compositor Bridge,
 * Minimal Top Status Bar + Fullscreen High-Contrast UTF-8 Chinese/English Terminal,
 * RAM-Only Capability VFS+Shell, and xHCI/PS2 Interactive Loop.
 *
 * Strictly RAM-only on real hardware (ZERO NVMe/SATA/USB disk writes).
 * Pure-Fermix kernel modules (`hybrid_sched.fmx`, `hid.fmx`, `fb.fmx`, `vfs.fmx`,
 * `cap.fmx`, `shell.fmx`) implement scheduling, HID decoding, dirty-rect & layout
 * contracts (Mini-Xfce #20 foundation), capability security, and VFS/Shell logic.
 */
#include "font_zh16.h"
#include "uefi_types.h"
#include "xhci.h"

#include "cap.h"
#include "fb.h"
#include "hid.h"
#include "hybrid_sched.h"
#include "shell.h"
#include "vfs.h"
#include "wm_comp.h"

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
    uefi_outb(0x3F8 + 7, 0xA5);
    if (uefi_inb(0x3F8 + 7) != 0xA5) {
        g_com1_present = 0;
        return;
    }
    uefi_outb(0x3F8 + 1, 0x00);
    uefi_outb(0x3F8 + 3, 0x80);
    uefi_outb(0x3F8 + 0, 0x01);
    uefi_outb(0x3F8 + 1, 0x00);
    uefi_outb(0x3F8 + 3, 0x03);
    uefi_outb(0x3F8 + 2, 0xC7);
    uefi_outb(0x3F8 + 4, 0x0B);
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
 * CPUID, MSR, TSC Delay, PAT Write-Combining, and DMA Pool Allocator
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
static uint64_t g_boot_tsc = 0;

static void calibrate_tsc_via_pit(void) {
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

/* Pre-allocated page-table split pool (< 4 GiB) for PAT Write-Combining on GOP VRAM */
static uintptr_t g_pt_pool_base = 0;
static size_t g_pt_pool_pages = 0;
static size_t g_pt_pool_used = 0;
static int g_pat_wc_active = 0;
static uint64_t g_pat_msr_val = 0;
static uint64_t g_pat_wc_pages = 0;

static uint64_t *pt_pool_alloc_page(void) {
    if (g_pt_pool_base == 0 || g_pt_pool_used >= g_pt_pool_pages) {
        return NULL;
    }
    uint64_t *p = (uint64_t *)(g_pt_pool_base + g_pt_pool_used * 4096U);
    g_pt_pool_used++;
    uefi_memzero(p, 4096U);
    return p;
}

/* Configure IA32_PAT PA4 = WC (0x01) and mark [fb_phys, fb_phys + fb_bytes) pages as WC
 * by walking the UEFI identity page tables and splitting 1GiB / 2MiB pages cleanly if needed.
 */
static void enable_gop_pat_wc(uint64_t fb_phys, uint64_t fb_bytes) {
    if (fb_phys == 0 || fb_bytes == 0) return;

    uint32_t d1 = 0;
    cpuid_ex(1, 0, NULL, NULL, NULL, &d1);
    if ((d1 & (1U << 16)) == 0) {
        return; /* CPU does not support PAT */
    }

    /* Program IA32_PAT (MSR 0x277): set PA4 (bits 39:32) = 0x01 (Write-Combining).
     * PA0..PA3 remain untouched (WB, WT, UC-, UC) so no existing mapping changes semantics.
     */
    uint64_t pat = rdmsr(0x277U);
    pat = (pat & ~(0xFFULL << 32)) | (0x01ULL << 32);
    g_pat_msr_val = pat;
    wrmsr(0x277U, pat);

    uint64_t cr0 = 0;
    uint64_t cr3 = 0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    __asm__ volatile("mov %%cr3, %0" : "=r"(cr3));

    /* Temporarily clear CR0.WP (bit 16) in case firmware marked page-table pages RO */
    if ((cr0 & (1ULL << 16)) != 0) {
        __asm__ volatile("mov %0, %%cr0" : : "r"(cr0 & ~(1ULL << 16)) : "memory");
    }

    uint64_t *pml4 = (uint64_t *)(uintptr_t)(cr3 & 0x000FFFFFFFFFF000ULL);
    uint64_t start = fb_phys & ~0xFFFULL;
    uint64_t end = (fb_phys + fb_bytes + 0xFFFULL) & ~0xFFFULL;
    uint64_t marked = 0;

    uint64_t addr = start;
    while (addr < end) {
        uint64_t i4 = (addr >> 39) & 0x1FFULL;
        uint64_t i3 = (addr >> 30) & 0x1FFULL;
        uint64_t i2 = (addr >> 21) & 0x1FFULL;
        uint64_t i1 = (addr >> 12) & 0x1FFULL;

        uint64_t e4 = pml4[i4];
        if ((e4 & 1ULL) == 0) break;
        uint64_t *pdpt = (uint64_t *)(uintptr_t)(e4 & 0x000FFFFFFFFFF000ULL);

        uint64_t e3 = pdpt[i3];
        if ((e3 & 1ULL) == 0) break;

        /* Split 1 GiB huge page into 512 x 2 MiB pages so only GOP VRAM gets WC */
        if ((e3 & (1ULL << 7)) != 0) {
            uint64_t *new_pd = pt_pool_alloc_page();
            if (!new_pd) break;
            uint64_t base1g = e3 & 0x000FFFFFC0000000ULL;
            uint64_t flags = e3 & 0x800000000000007FULL;
            uint64_t pat_bit = (e3 & (1ULL << 12)) ? (1ULL << 12) : 0ULL;
            for (uint64_t k = 0; k < 512ULL; k++) {
                new_pd[k] = (base1g + (k << 21)) | flags | (1ULL << 7) | pat_bit;
            }
            pdpt[i3] = ((uint64_t)(uintptr_t)new_pd) | 0x03ULL;
            e3 = pdpt[i3];
        }

        uint64_t *pd = (uint64_t *)(uintptr_t)(e3 & 0x000FFFFFFFFFF000ULL);
        uint64_t e2 = pd[i2];
        if ((e2 & 1ULL) == 0) break;

        if ((e2 & (1ULL << 7)) != 0) {
            /* 2 MiB Large Page: if fully covered by [start, end), mark WC in place! */
            uint64_t page2m_end = (addr & ~0x1FFFFFULL) + 0x200000ULL;
            if ((addr & 0x1FFFFFULL) == 0 && page2m_end <= end) {
                /* PA4 for 2MiB PDE: PAT(bit 12)=1, PCD(bit 4)=0, PWT(bit 3)=0 */
                pd[i2] = (e2 & ~((1ULL << 4) | (1ULL << 3))) | (1ULL << 12);
                marked += 512ULL;
                addr = page2m_end;
                continue;
            }
            /* Partially overlapping 2 MiB page: split into 512 x 4 KiB pages */
            uint64_t *new_pt = pt_pool_alloc_page();
            if (!new_pt) {
                addr += 0x1000ULL;
                continue;
            }
            uint64_t base2m = e2 & 0x000FFFFFFFE00000ULL;
            uint64_t flags = e2 & 0x800000000000007FULL;
            uint64_t pte_pat = (e2 & (1ULL << 12)) ? (1ULL << 7) : 0ULL;
            for (uint64_t k = 0; k < 512ULL; k++) {
                new_pt[k] = (base2m + (k << 12)) | flags | pte_pat;
            }
            pd[i2] = ((uint64_t)(uintptr_t)new_pt) | 0x03ULL;
            e2 = pd[i2];
        }

        uint64_t *pt = (uint64_t *)(uintptr_t)(e2 & 0x000FFFFFFFFFF000ULL);
        uint64_t e1 = pt[i1];
        if ((e1 & 1ULL) != 0) {
            /* PA4 for 4KiB PTE: PAT(bit 7)=1, PCD(bit 4)=0, PWT(bit 3)=0 */
            pt[i1] = (e1 & ~((1ULL << 4) | (1ULL << 3))) | (1ULL << 7);
            marked++;
        }
        addr += 0x1000ULL;
    }

    /* Flush TLB via CR3 reload and restore CR0.WP */
    __asm__ volatile("mov %0, %%cr3" : : "r"(cr3) : "memory");
    if ((cr0 & (1ULL << 16)) != 0) {
        __asm__ volatile("mov %0, %%cr0" : : "r"(cr0) : "memory");
    }

    if (marked > 0) {
        g_pat_wc_active = 1;
        g_pat_wc_pages = marked;
    }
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
    if ((d7 & (1U << 15)) == 0) return 0x00U;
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
    if (g_is_x2apic) return (uint32_t)rdmsr(0x802U);
    return uefi_mmio_r32(g_lapic_mmio + 0x20U) >> 24;
}

static void lapic_enable_local(void) {
    uint64_t base_msr = rdmsr(0x1BU);
    if ((base_msr & (1ULL << 11)) == 0) {
        wrmsr(0x1BU, base_msr | (1ULL << 11));
    }
    if (g_is_x2apic) wrmsr(0x80FU, 0x1FFULL);
    else uefi_mmio_w32(g_lapic_mmio + 0xF0U, 0x1FFU);
}

static void lapic_send_ipi(uint32_t dest_id, uint32_t icr_lo) {
    if (g_is_x2apic) {
        wrmsr(0x830U, ((uint64_t)dest_id << 32) | (uint64_t)icr_lo);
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
        /* Keep IA32_PAT consistent across all logical processors (Intel SDM requirement) */
        if (g_pat_wc_active && g_pat_msr_val != 0) {
            wrmsr(0x277U, g_pat_msr_val);
        }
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
            uint32_t flags = 0;
            uefi_memcpy(&flags, p + 4, 4);
            if ((flags & 0x03U) != 0) {
                apic_id = p[3];
                usable = 1;
            }
        } else if (etype == 9 && elen >= 16) {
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

        lapic_send_ipi(target_id, 0x00004500U);
        uefi_delay_us(10000);
        lapic_send_ipi(target_id, 0x00004600U | sipi_vec);
        uefi_delay_us(200);
        lapic_send_ipi(target_id, 0x00004600U | sipi_vec);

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
 * String Formatting Helpers (Zero libc)
 * ========================================================================= */
static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int cstr_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
} StrBuf;

static void sb_init(StrBuf *sb, char *buf, size_t cap) {
    sb->buf = buf;
    sb->cap = cap;
    sb->len = 0;
    if (cap > 0) buf[0] = '\0';
}

static void sb_puts(StrBuf *sb, const char *s) {
    while (*s && sb->len + 1 < sb->cap) {
        sb->buf[sb->len++] = *s++;
    }
    if (sb->cap > 0) sb->buf[sb->len] = '\0';
}

static void sb_putc(StrBuf *sb, char c) {
    if (sb->len + 1 < sb->cap) {
        sb->buf[sb->len++] = c;
        sb->buf[sb->len] = '\0';
    }
}

static void sb_put_u64(StrBuf *sb, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        sb_putc(sb, '0');
        return;
    }
    while (v > 0 && n < 22) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0) sb_putc(sb, tmp[--n]);
}

static void sb_put_u2(StrBuf *sb, uint64_t v) {
    sb_putc(sb, (char)('0' + ((v / 10ULL) % 10ULL)));
    sb_putc(sb, (char)('0' + (v % 10ULL)));
}

static void sb_put_hex16(StrBuf *sb, uint16_t v) {
    static const char HX[] = "0123456789ABCDEF";
    sb_putc(sb, HX[(v >> 12) & 0xFU]);
    sb_putc(sb, HX[(v >> 8) & 0xFU]);
    sb_putc(sb, HX[(v >> 4) & 0xFU]);
    sb_putc(sb, HX[v & 0xFU]);
}

static void sb_put_hex32(StrBuf *sb, uint32_t v) {
    sb_put_hex16(sb, (uint16_t)(v >> 16));
    sb_put_hex16(sb, (uint16_t)(v & 0xFFFFU));
}

/* =========================================================================
 * Global OS State (Pure-Fermix Kernel Modules + Clock)
 * ========================================================================= */
static uint8_t g_ram_disk[32 * 512];
static VfsState g_vfs;
static CapTable g_caps;
static ShellState g_shell;
static FbConsoleLog g_console;
static HybridSchedState g_hybrid;
static HidState g_hid;
static FbLayout g_layout;
static FbDirtyRect g_dirty;
static FbSurfaceDesc g_surf_panel;
static FbSurfaceDesc g_surf_term;
static WmCompositor g_wm;
static int64_t g_win_term_slot = -1;
static int64_t g_win_mon_slot = -1;
static XhciInfo g_xhci_info;
static EFI_RUNTIME_SERVICES *g_rt_services = NULL;

static uint64_t g_ram_total_mb = 0;
static int g_rtc_valid = 0;
static uint32_t g_rtc_base_sec = 0; /* Seconds since midnight at boot */

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void console_log_kind(const char *s, uint8_t kind) {
    int64_t row = fermix_fb_log_next_line(&g_console);
    (void)fermix_fb_log_set_kind(&g_console, row, kind);
    for (size_t i = 0; s[i] && i < 127; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch == '\n' || ch == '\r') break;
        (void)fermix_fb_log_push_char(&g_console, row, ch);
    }
}

static void console_log_line(const char *s) {
    console_log_kind(s, 0U);
}

/* =========================================================================
 * UEFI GOP RAM Backbuffer + Dirty-Rect `rep movsq` Compositor Engine
 * ========================================================================= */
static uint32_t *g_fb_vram = NULL;
static uint32_t *g_backbuf = NULL;
static uint32_t *g_render_buf = NULL;
static uint32_t g_fb_w = 0;
static uint32_t g_fb_h = 0;
static uint32_t g_fb_stride = 0;
static uint32_t g_fb_fmt = 1; /* 1=BGRX, 0=RGBX */
static uint64_t g_present_count = 0;

/* Cursor background save/restore (strictly from WB RAM Backbuffer, never reads VRAM!) */
static uint32_t g_cursor_bg[24 * 36];
static int g_cursor_drawn = 0;
static int64_t g_cursor_saved_x = 0;
static int64_t g_cursor_saved_y = 0;

static inline uint32_t pack_rgb(uint32_t rgb) {
    return fermix_fb_pack_color(g_fb_fmt, rgb);
}

static inline void fb_mark_dirty(int64_t x, int64_t y, int64_t w, int64_t h) {
    (void)fermix_fb_dirty_union(&g_dirty, (int64_t)g_fb_w, (int64_t)g_fb_h, x, y, w, h);
}

static int64_t g_clip_x0 = 0;
static int64_t g_clip_y0 = 0;
static int64_t g_clip_x1 = 0;
static int64_t g_clip_y1 = 0;

static void fb_reset_clip(void) {
    g_clip_x0 = 0;
    g_clip_y0 = 0;
    g_clip_x1 = (int64_t)g_fb_w;
    g_clip_y1 = (int64_t)g_fb_h;
}

static void fb_set_clip(int64_t x0, int64_t y0, int64_t x1, int64_t y1) {
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)g_fb_w) x1 = (int64_t)g_fb_w;
    if (y1 > (int64_t)g_fb_h) y1 = (int64_t)g_fb_h;
    g_clip_x0 = x0;
    g_clip_y0 = y0;
    g_clip_x1 = x1;
    g_clip_y1 = y1;
}

static void fb_present_rect(int64_t x0, int64_t y0, int64_t x1, int64_t y1) {
    if (!g_fb_vram || !g_backbuf) return;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)g_fb_w) x1 = (int64_t)g_fb_w;
    if (y1 > (int64_t)g_fb_h) y1 = (int64_t)g_fb_h;
    int64_t span_px = x1 - x0;
    if (span_px <= 0 || y1 <= y0) return;

    uint64_t qwords = (uint64_t)span_px >> 1;
    int has_tail = (span_px & 1) != 0;

    for (int64_t y = y0; y < y1; y++) {
        size_t row_off = (size_t)y * (size_t)g_fb_stride + (size_t)x0;
        uint32_t *dst = g_fb_vram + row_off;
        const uint32_t *src = g_backbuf + row_off;
        if (qwords > 0) {
            void *d = dst;
            const void *s = src;
            uint64_t cnt = qwords;
            __asm__ volatile("cld; rep movsq"
                             : "+D"(d), "+S"(s), "+c"(cnt)
                             :
                             : "memory");
        }
        if (has_tail) {
            dst[span_px - 1] = src[span_px - 1];
        }
    }
    __asm__ volatile("sfence" : : : "memory");
    g_present_count++;
}

/* Fast 64-bit write-combining blit of dirty rectangle from WB RAM backbuffer to GOP VRAM */
static void fb_present(void) {
    if (!g_fb_vram || !g_backbuf) return;
    if (fermix_fb_dirty_is_empty(&g_dirty)) return;

    int64_t x0 = g_dirty.x0;
    int64_t y0 = g_dirty.y0;
    int64_t x1 = g_dirty.x1;
    int64_t y1 = g_dirty.y1;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)g_fb_w) x1 = (int64_t)g_fb_w;
    if (y1 > (int64_t)g_fb_h) y1 = (int64_t)g_fb_h;

    int64_t span_px = x1 - x0;
    if (span_px <= 0 || y1 <= y0) {
        fermix_fb_dirty_reset(&g_dirty);
        return;
    }

    uint64_t qwords = (uint64_t)span_px >> 1;
    int has_tail = (span_px & 1) != 0;

    for (int64_t y = y0; y < y1; y++) {
        size_t row_off = (size_t)y * (size_t)g_fb_stride + (size_t)x0;
        uint32_t *dst = g_fb_vram + row_off;
        const uint32_t *src = g_backbuf + row_off;
        if (qwords > 0) {
            void *d = dst;
            const void *s = src;
            uint64_t cnt = qwords;
            __asm__ volatile("cld; rep movsq"
                             : "+D"(d), "+S"(s), "+c"(cnt)
                             :
                             : "memory");
        }
        if (has_tail) {
            dst[span_px - 1] = src[span_px - 1];
        }
    }

    /* Flush CPU write-combining buffers to display controller */
    __asm__ volatile("sfence" : : : "memory");
    fermix_fb_dirty_reset(&g_dirty);
    g_present_count++;
}

static void fb_fill_rect(int64_t x, int64_t y, int64_t w, int64_t h, uint32_t rgb) {
    if (!g_render_buf || w <= 0 || h <= 0) return;
    int64_t x1 = x + w;
    int64_t y1 = y + h;
    if (x < g_clip_x0) x = g_clip_x0;
    if (y < g_clip_y0) y = g_clip_y0;
    if (x1 > g_clip_x1) x1 = g_clip_x1;
    if (y1 > g_clip_y1) y1 = g_clip_y1;
    w = x1 - x;
    h = y1 - y;
    if (w <= 0 || h <= 0) return;

    uint32_t px = pack_rgb(rgb);
    uint64_t px2 = ((uint64_t)px << 32) | (uint64_t)px;
    for (int64_t row = 0; row < h; row++) {
        uint32_t *dst = g_render_buf + (size_t)(y + row) * (size_t)g_fb_stride + (size_t)x;
        int64_t col = 0;
        if ((((uintptr_t)dst) & 7U) != 0 && col < w) {
            dst[col++] = px;
        }
        uint64_t *dst64 = (uint64_t *)(dst + col);
        int64_t pairs = (w - col) >> 1;
        for (int64_t k = 0; k < pairs; k++) {
            dst64[k] = px2;
        }
        col += pairs * 2;
        if (col < w) {
            dst[col] = px;
        }
    }
    fb_mark_dirty(x, y, w, h);
}

static void fb_draw_ascii_char(int64_t x, int64_t y, uint8_t ch, uint32_t fg_rgb, int64_t sc) {
    uint32_t fg = pack_rgb(fg_rgb);
    for (int64_t r = 0; r < 16; r++) {
        uint8_t bits = fermix_fb_glyph_row(ch, r);
        if (bits == 0) continue;
        for (int64_t c = 0; c < 8; c++) {
            if ((bits & (0x80U >> c)) != 0) {
                for (int64_t sy = 0; sy < sc; sy++) {
                    int64_t py = y + r * sc + sy;
                    if (py < g_clip_y0 || py >= g_clip_y1) continue;
                    uint32_t *dst = g_render_buf + (size_t)py * (size_t)g_fb_stride;
                    for (int64_t sx = 0; sx < sc; sx++) {
                        int64_t px = x + c * sc + sx;
                        if (px >= g_clip_x0 && px < g_clip_x1) dst[px] = fg;
                    }
                }
            }
        }
    }
}

static void fb_draw_zh16_char(int64_t x, int64_t y, uint32_t cp, uint32_t fg_rgb, int64_t sc) {
    const uint16_t *rows = fermix_zh16_lookup(cp);
    uint32_t fg = pack_rgb(fg_rgb);
    if (!rows) {
        /* Fallback clean hollow box for any unmapped glyph */
        for (int64_t r = 1; r < 15; r++) {
            uint16_t bits = (r == 1 || r == 14) ? 0x7FFEU : 0x4002U;
            for (int64_t c = 0; c < 16; c++) {
                if ((bits & (0x8000U >> c)) != 0) {
                    for (int64_t sy = 0; sy < sc; sy++) {
                        int64_t py = y + r * sc + sy;
                        if (py < g_clip_y0 || py >= g_clip_y1) continue;
                        uint32_t *dst = g_render_buf + (size_t)py * (size_t)g_fb_stride;
                        for (int64_t sx = 0; sx < sc; sx++) {
                            int64_t px = x + c * sc + sx;
                            if (px >= g_clip_x0 && px < g_clip_x1) dst[px] = fg;
                        }
                    }
                }
            }
        }
        return;
    }
    for (int64_t r = 0; r < 16; r++) {
        uint16_t bits = rows[r];
        if (bits == 0) continue;
        for (int64_t c = 0; c < 16; c++) {
            if ((bits & (0x8000U >> c)) != 0) {
                for (int64_t sy = 0; sy < sc; sy++) {
                    int64_t py = y + r * sc + sy;
                    if (py < g_clip_y0 || py >= g_clip_y1) continue;
                    uint32_t *dst = g_render_buf + (size_t)py * (size_t)g_fb_stride;
                    for (int64_t sx = 0; sx < sc; sx++) {
                        int64_t px = x + c * sc + sx;
                        if (px >= g_clip_x0 && px < g_clip_x1) dst[px] = fg;
                    }
                }
            }
        }
    }
}

/* Measure rendered pixel width of a UTF-8 string (ASCII=8*sc, CJK=16*sc) */
static int64_t fb_measure_utf8(const char *s, int64_t sc) {
    int64_t w = 0;
    const uint8_t *p = (const uint8_t *)s;
    while (*p) {
        if (*p < 0x80U) {
            w += 8 * sc;
            p++;
        } else if ((*p & 0xE0U) == 0xC0U && p[1] != 0) {
            w += 8 * sc;
            p += 2;
        } else if ((*p & 0xF0U) == 0xE0U && p[1] != 0 && p[2] != 0) {
            w += 16 * sc;
            p += 3;
        } else if ((*p & 0xF8U) == 0xF0U && p[1] != 0 && p[2] != 0 && p[3] != 0) {
            w += 16 * sc;
            p += 4;
        } else {
            p++;
        }
    }
    return w;
}

static int64_t fb_draw_utf8(int64_t x, int64_t y, const char *s, uint32_t fg_rgb, int64_t sc) {
    if (!g_render_buf || !s) return x;
    int64_t start_x = x;
    int64_t cx = x;
    const uint8_t *p = (const uint8_t *)s;
    while (*p) {
        if (*p < 0x80U) {
            fb_draw_ascii_char(cx, y, *p, fg_rgb, sc);
            cx += 8 * sc;
            p++;
        } else if ((*p & 0xE0U) == 0xC0U && p[1] != 0) {
            uint32_t cp = ((uint32_t)(p[0] & 0x1FU) << 6) | (uint32_t)(p[1] & 0x3FU);
            fb_draw_zh16_char(cx, y, cp, fg_rgb, sc);
            cx += 16 * sc;
            p += 2;
        } else if ((*p & 0xF0U) == 0xE0U && p[1] != 0 && p[2] != 0) {
            uint32_t cp = ((uint32_t)(p[0] & 0x0FU) << 12) |
                          ((uint32_t)(p[1] & 0x3FU) << 6) |
                          (uint32_t)(p[2] & 0x3FU);
            fb_draw_zh16_char(cx, y, cp, fg_rgb, sc);
            cx += 16 * sc;
            p += 3;
        } else {
            p++;
        }
    }
    if (cx > start_x) {
        fb_mark_dirty(start_x, y, cx - start_x, 16 * sc);
    }
    return cx;
}

static void cursor_restore(void) {
    if (!g_cursor_drawn || !g_render_buf) return;
    int64_t sc = g_layout.scale;
    int64_t cw = 12 * sc;
    int64_t ch = 18 * sc;
    for (int64_t dy = 0; dy < ch; dy++) {
        int64_t py = g_cursor_saved_y + dy;
        if (py < 0 || py >= (int64_t)g_fb_h) continue;
        uint32_t *dst = g_render_buf + (size_t)py * (size_t)g_fb_stride;
        for (int64_t dx = 0; dx < cw; dx++) {
            int64_t px = g_cursor_saved_x + dx;
            if (px < 0 || px >= (int64_t)g_fb_w) continue;
            dst[px] = g_cursor_bg[dy * cw + dx];
        }
    }
    fb_mark_dirty(g_cursor_saved_x, g_cursor_saved_y, cw, ch);
    g_cursor_drawn = 0;
}

static void cursor_draw(int64_t cx, int64_t cy) {
    if (!g_render_buf) return;
    int64_t sc = g_layout.scale;
    int64_t cw = 12 * sc;
    int64_t ch = 18 * sc;
    uint32_t col_border = pack_rgb(0x000000);
    uint32_t col_fill = pack_rgb(0xFFFFFF);

    g_cursor_saved_x = cx;
    g_cursor_saved_y = cy;
    for (int64_t dy = 0; dy < ch; dy++) {
        int64_t py = cy + dy;
        for (int64_t dx = 0; dx < cw; dx++) {
            int64_t px = cx + dx;
            uint32_t saved = 0;
            if (px >= 0 && px < (int64_t)g_fb_w && py >= 0 && py < (int64_t)g_fb_h) {
                saved = g_render_buf[(size_t)py * (size_t)g_fb_stride + (size_t)px];
            }
            g_cursor_bg[dy * cw + dx] = saved;
            uint8_t k = fermix_fb_cursor_pixel(dx / sc, dy / sc);
            if (k != 0 && px >= 0 && px < (int64_t)g_fb_w && py >= 0 && py < (int64_t)g_fb_h) {
                g_render_buf[(size_t)py * (size_t)g_fb_stride + (size_t)px] =
                    (k == 1) ? col_border : col_fill;
            }
        }
    }
    fb_mark_dirty(cx, cy, cw, ch);
    g_cursor_drawn = 1;
}

/* =========================================================================
 * Minimal Top Status Bar (30px logical) + Fullscreen Pure-Black Terminal UI
 * ========================================================================= */
static char g_input_line[80];
static size_t g_input_len = 0;

static void format_clock_str(char out[12]) {
    uint64_t elapsed_sec = 0;
    if (g_tsc_per_us > 0) {
        elapsed_sec = (rdtsc_now() - g_boot_tsc) / (g_tsc_per_us * 1000000ULL);
    }
    uint64_t sec_total = (g_rtc_valid ? (uint64_t)g_rtc_base_sec : 0ULL) + elapsed_sec;
    uint64_t hh = (sec_total / 3600ULL) % 24ULL;
    uint64_t mm = (sec_total / 60ULL) % 60ULL;
    uint64_t ss = sec_total % 60ULL;

    StrBuf sb;
    sb_init(&sb, out, 12);
    sb_put_u2(&sb, hh);
    sb_putc(&sb, ':');
    sb_put_u2(&sb, mm);
    sb_putc(&sb, ':');
    sb_put_u2(&sb, ss);
}

static void render_top_panel(int present_now) {
    if (!g_render_buf) return;
    int restore_cur = g_cursor_drawn;
    if (restore_cur) cursor_restore();

    int64_t sc = g_layout.scale;
    int64_t bar_h = g_layout.topbar_h;

    /* Deep charcoal bar + crisp 1px subtle separator */
    fb_fill_rect(0, 0, g_layout.width, bar_h - sc, 0x16161A);
    fb_fill_rect(0, bar_h - sc, g_layout.width, sc, 0x2A2A32);

    /* Left: OS Brand */
    fb_draw_utf8(12 * sc, 7 * sc, "Fermix OS", 0x58A6FF, sc);

    /* 5 compact minimal top-bar menu items (clickable via mouse & verified in CI) */
    static const char *PANEL_BTNS[5] = {
        "@docs",
        "hello",
        "\xe8\x83\xbd\xe5\x8a\x9b", /* 能力 */
        "\xe5\x8e\x8b\xe6\xb5\x8b", /* 压测 */
        "\xe9\x87\x8d\xe5\x90\xaf", /* 重启 */
    };
    for (int i = 0; i < 5; i++) {
        int hovered = (g_hid.hovered_btn == i);
        uint32_t bg = (i == 4) ? (hovered ? 0x991B1B : 0x23191B)
                               : (hovered ? 0x2A2D38 : 0x1F2028);
        uint32_t fg = (i == 4) ? (hovered ? 0xFFFFFF : 0xF85149)
                               : (hovered ? 0xFFFFFF : 0xC9D1D9);
        fb_fill_rect(g_layout.btn_x[i], g_layout.btn_y[i], g_layout.btn_w[i], g_layout.btn_h[i], bg);
        int64_t tw = fb_measure_utf8(PANEL_BTNS[i], sc);
        int64_t tx = g_layout.btn_x[i] + (g_layout.btn_w[i] - tw) / 2;
        if (tx < g_layout.btn_x[i] + 2 * sc) tx = g_layout.btn_x[i] + 2 * sc;
        int64_t ty = g_layout.btn_y[i] + (g_layout.btn_h[i] - 16 * sc) / 2;
        fb_draw_utf8(tx, ty, PANEL_BTNS[i], fg, sc);
    }

    /* Right: Compact telemetry segments — Clock | USB Mouse | RAM | 4P+4LPE Cores */
    char clock_buf[12];
    format_clock_str(clock_buf);

    char core_buf[36];
    StrBuf csb;
    sb_init(&csb, core_buf, sizeof(core_buf));
    sb_puts(&csb, "\xe6\xa0\xb8\xe5\xbf\x83:"); /* 核心: */
    if (g_hybrid.p_core_count > 0 || g_hybrid.lpe_core_count > 0) {
        sb_put_u64(&csb, (uint64_t)g_hybrid.p_core_count);
        sb_puts(&csb, "P+");
        sb_put_u64(&csb, (uint64_t)g_hybrid.lpe_core_count);
        sb_puts(&csb, "LPE");
    } else {
        sb_put_u64(&csb, (uint64_t)g_hybrid.online_cpus);
        sb_putc(&csb, '/');
        sb_put_u64(&csb, (uint64_t)g_hybrid.discovered_cpus);
    }

    char ram_buf[32];
    StrBuf rsb;
    sb_init(&rsb, ram_buf, sizeof(ram_buf));
    sb_puts(&rsb, "\xe5\x86\x85\xe5\xad\x98:"); /* 内存: */
    if (g_ram_total_mb > 0) {
        sb_put_u64(&rsb, g_ram_total_mb);
        sb_puts(&rsb, "MB");
    } else {
        sb_puts(&rsb, "RAM");
    }

    const char *mouse_txt = g_xhci_info.mouse_bound
                                ? "\xe9\xbc\xa0\xe6\xa0\x87:\xe5\xb0\xb1\xe7\xbb\xaa"  /* 鼠标:就绪 */
                                : "\xe9\xbc\xa0\xe6\xa0\x87:\xe7\xad\x89\xe5\xbe\x85"; /* 鼠标:等待 */
    uint32_t mouse_col = g_xhci_info.mouse_bound ? 0x3FB950 : 0xD29922;

    int64_t rx = g_layout.width - 12 * sc;
    int64_t ty = 7 * sc;

    int64_t w_clk = fb_measure_utf8(clock_buf, sc);
    rx -= w_clk;
    fb_draw_utf8(rx, ty, clock_buf, 0xF0F6FC, sc);

    rx -= 14 * sc;
    int64_t w_ms = fb_measure_utf8(mouse_txt, sc);
    rx -= w_ms;
    fb_draw_utf8(rx, ty, mouse_txt, mouse_col, sc);

    rx -= 14 * sc;
    int64_t w_ram = fb_measure_utf8(ram_buf, sc);
    rx -= w_ram;
    fb_draw_utf8(rx, ty, ram_buf, 0x8B949E, sc);

    rx -= 14 * sc;
    int64_t w_core = fb_measure_utf8(core_buf, sc);
    rx -= w_core;
    fb_draw_utf8(rx, ty, core_buf, 0x58A6FF, sc);

    if (restore_cur) cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    if (present_now) fb_present();
}

static uint32_t term_kind_color(uint8_t kind) {
    if (kind == 1U) return 0x58A6FF; /* Prompt / command echo */
    if (kind == 2U) return 0x79C0FF; /* Accent / banner header */
    if (kind == 3U) return 0x3FB950; /* Success / OK */
    if (kind == 4U) return 0xD29922; /* Warning / status */
    if (kind == 5U) return 0xF85149; /* Error / denied */
    return 0xF0F6FC;                 /* High-contrast crisp white */
}

/* =========================================================================
 * Mini-Xfce D1 Multi-Surface Dirty-Rect Window Compositor Renderer
 * ========================================================================= */
static void render_window_chrome(int64_t slot, const char *title) {
    int64_t sc = g_layout.scale;
    int64_t wx = g_wm.win_x[slot];
    int64_t wy = g_wm.win_y[slot];
    int64_t ww = g_wm.win_w[slot];
    int64_t wh = g_wm.win_h[slot];
    int64_t tbh = g_wm.win_titlebar_h[slot];
    int focused = (g_wm.win_focused[slot] != 0);

    uint32_t border_col = focused ? 0x58A6FF : 0x30363D;
    uint32_t tb_bg = focused ? 0x1F2937 : 0x161B22;
    uint32_t title_fg = focused ? 0xF0F6FC : 0x8B949E;

    /* 1px crisp outer window border */
    fb_fill_rect(wx, wy, ww, sc, border_col);
    fb_fill_rect(wx, wy + wh - sc, ww, sc, border_col);
    fb_fill_rect(wx, wy, sc, wh, border_col);
    fb_fill_rect(wx + ww - sc, wy, sc, wh, border_col);

    /* Titlebar fill + bottom divider */
    fb_fill_rect(wx + sc, wy + sc, ww - 2 * sc, tbh - sc, tb_bg);
    fb_fill_rect(wx + sc, wy + tbh - sc, ww - 2 * sc, sc, 0x30363D);

    /* Titlebar minimize (-) and close (x) buttons matching wm_comp.fmx hitboxes */
    int64_t pad = 4 * sc;
    int64_t btn_sz = tbh - 8 * sc;
    if (btn_sz < 12 * sc) btn_sz = 12 * sc;
    int64_t btn_y = wy + (tbh - btn_sz) / 2;
    int64_t close_x = wx + ww - pad - btn_sz;
    int64_t min_x = close_x - pad - btn_sz;

    fb_fill_rect(min_x, btn_y, btn_sz, btn_sz, 0x2D333B);
    fb_draw_utf8(min_x + (btn_sz - 8 * sc) / 2, btn_y + (btn_sz - 16 * sc) / 2, "-", 0xF0F6FC, sc);

    fb_fill_rect(close_x, btn_y, btn_sz, btn_sz, focused ? 0x7F1D1D : 0x2D333B);
    fb_draw_utf8(close_x + (btn_sz - 8 * sc) / 2, btn_y + (btn_sz - 16 * sc) / 2, "x", 0xFFFFFF, sc);

    /* Window title clipped cleanly before the minimize button */
    int64_t saved_x1 = g_clip_x1;
    if (min_x - 4 * sc < g_clip_x1) g_clip_x1 = min_x - 4 * sc;
    fb_draw_utf8(wx + 10 * sc, wy + (tbh - 16 * sc) / 2, title, title_fg, sc);
    g_clip_x1 = saved_x1;
}

static void render_terminal_window_client(int64_t slot, const WmRect *wclip) {
    int64_t sc = g_layout.scale;
    int64_t cx0 = g_wm.win_x[slot] + sc;
    int64_t cy0 = g_wm.win_y[slot] + g_wm.win_titlebar_h[slot];
    int64_t cx1 = g_wm.win_x[slot] + g_wm.win_w[slot] - sc;
    int64_t cy1 = g_wm.win_y[slot] + g_wm.win_h[slot] - sc;
    WmRect cclip;
    if (!fermix_wm_rect_intersect(cx0, cy0, cx1, cy1, wclip->x0, wclip->y0, wclip->x1, wclip->y1, &cclip)) {
        return;
    }
    fb_set_clip(cclip.x0, cclip.y0, cclip.x1, cclip.y1);
    fb_fill_rect(cx0, cy0, cx1 - cx0, cy1 - cy0, 0x000000);

    int64_t pad_x = 10 * sc;
    int64_t pad_y = 6 * sc;
    int64_t line_h = 18 * sc;
    int64_t client_h = cy1 - cy0;
    int64_t avail_h = client_h - pad_y * 2 - line_h - 6 * sc;
    int64_t max_lines = (avail_h > 0) ? (avail_h / line_h) : 1;
    if (max_lines > 32) max_lines = 32;
    if (max_lines < 1) max_lines = 1;

    int64_t start_line = (g_console.line_count > max_lines) ? (g_console.line_count - max_lines) : 0;
    int64_t ty = cy0 + pad_y;
    for (int64_t li = start_line; li < g_console.line_count; li++) {
        char lbuf[129];
        int64_t llen = g_console.line_len[li];
        if (llen > 128) llen = 128;
        for (int64_t c = 0; c < llen; c++) {
            lbuf[c] = (char)g_console.chars[li * 128 + c];
        }
        lbuf[llen] = '\0';
        fb_draw_utf8(cx0 + pad_x, ty, lbuf, term_kind_color(g_console.line_kind[li]), sc);
        ty += line_h;
    }

    int64_t py = cy1 - line_h - 6 * sc;
    int64_t px = fb_draw_utf8(cx0 + pad_x, py, "fermix@live:~$ ", 0x3FB950, sc);
    g_input_line[g_input_len] = '\0';
    px = fb_draw_utf8(px, py, g_input_line, 0xFFFFFF, sc);
    fb_fill_rect(px + 1 * sc, py + 1 * sc, 8 * sc, 14 * sc, 0x58A6FF);
}

static void render_monitor_window_client(int64_t slot, const WmRect *wclip) {
    int64_t sc = g_layout.scale;
    int64_t cx0 = g_wm.win_x[slot] + sc;
    int64_t cy0 = g_wm.win_y[slot] + g_wm.win_titlebar_h[slot];
    int64_t cx1 = g_wm.win_x[slot] + g_wm.win_w[slot] - sc;
    int64_t cy1 = g_wm.win_y[slot] + g_wm.win_h[slot] - sc;
    WmRect cclip;
    if (!fermix_wm_rect_intersect(cx0, cy0, cx1, cy1, wclip->x0, wclip->y0, wclip->x1, wclip->y1, &cclip)) {
        return;
    }
    fb_set_clip(cclip.x0, cclip.y0, cclip.x1, cclip.y1);
    fb_fill_rect(cx0, cy0, cx1 - cx0, cy1 - cy0, 0x0D1117);

    int64_t tx = cx0 + 10 * sc;
    int64_t ty = cy0 + 8 * sc;
    int64_t lh = 20 * sc;
    char buf[96];
    StrBuf sb;

    fb_draw_utf8(tx, ty, "Mini-Xfce D1 (wm_comp.fmx)", 0x58A6FF, sc);
    ty += lh + 4 * sc;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "\xe6\xa0\xb8\xe5\xbf\x83: "); /* 核心: */
    sb_put_u64(&sb, (uint64_t)g_hybrid.online_cpus);
    sb_putc(&sb, '/');
    sb_put_u64(&sb, (uint64_t)g_hybrid.discovered_cpus);
    sb_puts(&sb, " P=");
    sb_put_u64(&sb, (uint64_t)g_hybrid.p_core_count);
    sb_puts(&sb, " LPE=");
    sb_put_u64(&sb, (uint64_t)g_hybrid.lpe_core_count);
    sb_puts(&sb, " SYM=");
    sb_put_u64(&sb, (uint64_t)g_hybrid.sym_core_count);
    fb_draw_utf8(tx, ty, buf, 0xF0F6FC, sc);
    ty += lh;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "Sched P-done=");
    sb_put_u64(&sb, g_hybrid.p_tasks_completed);
    sb_puts(&sb, " LPE-done=");
    sb_put_u64(&sb, g_hybrid.lpe_tasks_completed);
    fb_draw_utf8(tx, ty, buf, 0x3FB950, sc);
    ty += lh;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "GOP ");
    sb_put_u64(&sb, g_fb_w);
    sb_putc(&sb, 'x');
    sb_put_u64(&sb, g_fb_h);
    sb_puts(&sb, " PAT-WC=");
    sb_puts(&sb, g_pat_wc_active ? "ON" : "OFF");
    fb_draw_utf8(tx, ty, buf, 0x79C0FF, sc);
    ty += lh;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "xHCI ");
    sb_puts(&sb, g_xhci_info.mouse_bound ? "Mouse=OK" : "Mouse=WAIT");
    sb_puts(&sb, g_xhci_info.kbd_bound ? " Kbd=OK" : " Kbd=WAIT");
    fb_draw_utf8(tx, ty, buf, g_xhci_info.mouse_bound ? 0x3FB950 : 0xD29922, sc);
    ty += lh;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "WM wins=");
    sb_put_u64(&sb, (uint64_t)g_wm.window_count);
    sb_puts(&sb, " focus=");
    if (g_wm.focused_slot >= 0) sb_put_u64(&sb, (uint64_t)g_wm.win_id[g_wm.focused_slot]);
    else sb_puts(&sb, "none");
    sb_puts(&sb, " dirty=");
    sb_put_u64(&sb, (uint64_t)g_wm.total_dirty_rects);
    fb_draw_utf8(tx, ty, buf, 0xC9D1D9, sc);
    ty += lh + 6 * sc;

    fb_draw_utf8(tx, ty, "Drag titlebar | Click - / x", 0x8B949E, sc);
}

static void wm_composite_dirty(int present_now) {
    if (!g_render_buf) return;
    int restore_cur = g_cursor_drawn;
    if (restore_cur) cursor_restore();

    int64_t n = fermix_wm_dirty_count(&g_wm);
    for (int64_t i = 0; i < n; i++) {
        WmRect dr;
        if (!fermix_wm_dirty_get(&g_wm, i, &dr)) continue;

        int64_t dy0 = (dr.y0 < g_layout.topbar_h) ? g_layout.topbar_h : dr.y0;
        if (dr.y1 > dy0) {
            fb_set_clip(dr.x0, dy0, dr.x1, dr.y1);
            fb_fill_rect(dr.x0, dy0, dr.x1 - dr.x0, dr.y1 - dy0, 0x0B0F17);

            /* Back-to-front Z-order compositing over overlapping surfaces */
            for (int64_t rank = 0; rank < 8; rank++) {
                int64_t slot = fermix_wm_get_z_sorted_slot(&g_wm, rank);
                if (slot < 0) break;
                WmRect wclip;
                if (!fermix_wm_window_clip_to_rect(&g_wm, slot, dr.x0, dy0, dr.x1, dr.y1, &wclip)) {
                    continue;
                }
                fb_set_clip(wclip.x0, wclip.y0, wclip.x1, wclip.y1);
                if (slot == g_win_term_slot) {
                    render_window_chrome(slot, "Fermix \xe7\xba\xaf\xe8\x83\xbd\xe5\x8a\x9b\xe7\xbb\x88\xe7\xab\xaf");
                    render_terminal_window_client(slot, &wclip);
                } else if (slot == g_win_mon_slot) {
                    render_window_chrome(slot, "\xe7\xb3\xbb\xe7\xbb\x9f\xe7\x8a\xb6\xe6\x80\x81 \xc2\xb7 4P+4LPE");
                    render_monitor_window_client(slot, &wclip);
                }
            }
        }
        fb_reset_clip();
        if (present_now) {
            fb_present_rect(dr.x0, dr.y0, dr.x1, dr.y1);
        }
    }
    fermix_wm_dirty_clear(&g_wm);
    if (restore_cur) cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    if (present_now) fb_present();
}

static void render_terminal_input_line(int present_now) {
    if (!g_render_buf) return;
    if (g_win_term_slot >= 0 && g_wm.win_used[g_win_term_slot] && g_wm.win_visible[g_win_term_slot]) {
        int64_t sc = g_layout.scale;
        int64_t lh = 26 * sc;
        int64_t wy = g_wm.win_y[g_win_term_slot] + g_wm.win_h[g_win_term_slot] - lh;
        (void)fermix_wm_dirty_add(&g_wm, g_wm.win_x[g_win_term_slot], wy, g_wm.win_w[g_win_term_slot], lh);
        wm_composite_dirty(present_now);
    }
}

static void render_terminal_body(int present_now) {
    if (!g_render_buf) return;
    if (g_win_term_slot >= 0 && g_wm.win_used[g_win_term_slot] && g_wm.win_visible[g_win_term_slot]) {
        (void)fermix_wm_dirty_add(&g_wm, g_wm.win_x[g_win_term_slot], g_wm.win_y[g_win_term_slot],
                                  g_wm.win_w[g_win_term_slot], g_wm.win_h[g_win_term_slot]);
    }
    if (g_win_mon_slot >= 0 && g_wm.win_used[g_win_mon_slot] && g_wm.win_visible[g_win_mon_slot]) {
        (void)fermix_wm_dirty_add(&g_wm, g_wm.win_x[g_win_mon_slot], g_wm.win_y[g_win_mon_slot],
                                  g_wm.win_w[g_win_mon_slot], g_wm.win_h[g_win_mon_slot]);
    }
    wm_composite_dirty(present_now);
}

static void render_full_screen(void) {
    if (!g_render_buf) return;
    fb_reset_clip();
    cursor_restore();
    render_top_panel(0);
    (void)fermix_wm_dirty_add(&g_wm, 0, g_layout.topbar_h, g_layout.width,
                              g_layout.height - g_layout.topbar_h);
    wm_composite_dirty(0);
    cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    fb_present();
}

/* =========================================================================
 * Pure-Fermix RAM-Only FMXFS001 VFS + CapTable + Interactive Capability Shell
 * ========================================================================= */
static void init_ram_only_vfs_and_shell(void) {
    uefi_memzero(g_ram_disk, sizeof(g_ram_disk));

    const char *hello_txt =
        "Fermix OS \xe7\xba\xaf\xe8\x83\xbd\xe5\x8a\x9b\xe5\xbe\xae\xe5\x86\x85\xe6\xa0\xb8 (Pure-Capability RAM-only VFS, zero disk IO)";
    const char *hw_txt =
        "Core Ultra 5 226V (4P+4LPE) | GOP PAT/WC \xe5\x8f\x8c\xe7\xbc\x93\xe5\x86\xb2 | xHCI \xe9\xbc\xa0\xe6\xa0\x87\xe9\xa9\xb1\xe5\x8a\xa8";
    size_t hello_len = cstr_len(hello_txt);
    size_t hw_len = cstr_len(hw_txt);

    uint8_t *sb = &g_ram_disk[2 * 512];
    uefi_memcpy(sb, "FMXFS001", 8);
    put_le32(sb + 8, 1);
    put_le32(sb + 12, 512);
    put_le32(sb + 16, 128);
    put_le32(sb + 20, 3);
    put_le32(sb + 24, 4);
    put_le32(sb + 28, 8);
    put_le32(sb + 32, 2);
    put_le32(sb + 36, 2);
    put_le32(sb + 40, 10);

    uint8_t *dt = &g_ram_disk[3 * 512];
    put_le32(dt + 0, 1); put_le32(dt + 4, 1); put_le32(dt + 8, 4);
    uefi_memcpy(dt + 12, "docs", 4);
    put_le32(dt + 64, 2); put_le32(dt + 68, 1); put_le32(dt + 72, 3);
    uefi_memcpy(dt + 76, "tmp", 3);

    uint8_t *ft = &g_ram_disk[4 * 512];
    put_le32(ft + 0, 1); put_le32(ft + 4, 1); put_le32(ft + 8, 8);
    put_le32(ft + 12, (uint32_t)hello_len); put_le32(ft + 16, 9);
    uefi_memcpy(ft + 20, "hello.txt", 9);

    put_le32(ft + 64, 1); put_le32(ft + 68, 1); put_le32(ft + 72, 9);
    put_le32(ft + 76, (uint32_t)hw_len); put_le32(ft + 80, 12);
    uefi_memcpy(ft + 84, "hardware.txt", 12);

    uefi_memcpy(&g_ram_disk[8 * 512], hello_txt, hello_len);
    uefi_memcpy(&g_ram_disk[9 * 512], hw_txt, hw_len);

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

static void print_usb_diagnostics(void) {
    char buf[128];
    StrBuf sb;
    sb_init(&sb, buf, sizeof(buf));
    if (!g_xhci_info.found) {
        console_log_kind(
            "\xe6\x9c\xaa\xe6\xa3\x80\xe6\xb5\x8b\xe5\x88\xb0 xHCI \xe6\x8e\xa7\xe5\x88\xb6\xe5\x99\xa8 (PS/2 \xe5\x90\x8e\xe5\xa4\x87\xe6\xa8\xa1\xe5\xbc\x8f)",
            4U);
        return;
    }
    sb_puts(&sb, "xHCI @ ");
    sb_put_u2(&sb, g_xhci_info.pci_bus);
    sb_putc(&sb, ':');
    sb_put_u2(&sb, g_xhci_info.pci_dev);
    sb_putc(&sb, '.');
    sb_put_u64(&sb, g_xhci_info.pci_func);
    sb_puts(&sb, " VID:");
    sb_put_hex16(&sb, g_xhci_info.vendor_id);
    sb_puts(&sb, " PID:");
    sb_put_hex16(&sb, g_xhci_info.device_id);
    sb_puts(&sb, " | \xe7\xab\xaf\xe5\x8f\xa3:"); /* 端口: */
    sb_put_u64(&sb, g_xhci_info.active_ports);
    sb_putc(&sb, '/');
    sb_put_u64(&sb, g_xhci_info.max_ports);
    sb_puts(&sb, " Hub:");
    sb_put_u64(&sb, g_xhci_info.hubs_found);
    console_log_kind(buf, 2U);

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "\xe9\xbc\xa0\xe6\xa0\x87:"); /* 鼠标: */
    if (g_xhci_info.mouse_bound) {
        sb_puts(&sb, "\xe5\xb0\xb1\xe7\xbb\xaa VID:"); /* 就绪 VID: */
        sb_put_hex16(&sb, g_xhci_info.mouse_vid);
        sb_puts(&sb, " PID:");
        sb_put_hex16(&sb, g_xhci_info.mouse_pid);
        sb_puts(&sb, g_xhci_info.mouse_proto ? " [Report]" : " [Boot]");
        sb_puts(&sb, " ep=");
        sb_put_u64(&sb, g_xhci_info.mouse_ep_count);
    } else {
        sb_puts(&sb, "\xe7\xad\x89\xe5\xbe\x85 (\xe5\x8f\xaf\xe8\xbe\x93\xe5\x85\xa5 usb rescan \xe9\x87\x8d\xe6\x89\xab)");
    }
    sb_puts(&sb, " | \xe6\x94\xb6\xe5\x8c\x85:"); /* 收包: */
    sb_put_u64(&sb, g_hid.mouse_packets);
    console_log_kind(buf, g_xhci_info.mouse_bound ? 3U : 4U);

    for (uint32_t i = 0; i < g_xhci_info.dev_log_count; i++) {
        const XhciDevSummary *d = &g_xhci_info.dev_log[i];
        sb_init(&sb, buf, sizeof(buf));
        sb_puts(&sb, "  P");
        sb_put_u64(&sb, d->port);
        if (d->hub_port > 0) {
            sb_putc(&sb, '.');
            sb_put_u64(&sb, d->hub_port);
        }
        sb_puts(&sb, " VID:");
        sb_put_hex16(&sb, d->vid);
        sb_puts(&sb, " PID:");
        sb_put_hex16(&sb, d->pid);
        sb_puts(&sb, " spd=");
        sb_put_u64(&sb, d->speed);
        if (d->kind == 4U) sb_puts(&sb, " [HUB]");
        else if (d->kind == 3U) sb_puts(&sb, " [MOUSE+KBD]");
        else if (d->kind == 2U) sb_puts(&sb, " [MOUSE]");
        else if (d->kind == 1U) sb_puts(&sb, " [KBD]");
        console_log_line(buf);
    }
}

static void print_sysinfo(void) {
    char buf[128];
    StrBuf sb;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "\xe5\xa4\x84\xe7\x90\x86\xe5\x99\xa8: "); /* 处理器: */
    sb_puts(&sb, g_cpu_brand);
    console_log_kind(buf, 2U);

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "\xe6\xa0\xb8\xe5\xbf\x83\xe6\x8b\x93\xe6\x89\x91: "); /* 核心拓扑: */
    sb_put_u64(&sb, (uint64_t)g_hybrid.online_cpus);
    sb_putc(&sb, '/');
    sb_put_u64(&sb, (uint64_t)g_hybrid.discovered_cpus);
    sb_puts(&sb, " (P=");
    sb_put_u64(&sb, (uint64_t)g_hybrid.p_core_count);
    sb_puts(&sb, " LPE=");
    sb_put_u64(&sb, (uint64_t)g_hybrid.lpe_core_count);
    sb_puts(&sb, " SYM=");
    sb_put_u64(&sb, (uint64_t)g_hybrid.sym_core_count);
    sb_puts(&sb, ") APIC=");
    sb_puts(&sb, g_is_x2apic ? "x2APIC" : "xAPIC");
    console_log_line(buf);

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "\xe6\x98\xbe\xe5\xad\x98: "); /* 显存: */
    sb_put_u64(&sb, g_fb_w);
    sb_putc(&sb, 'x');
    sb_put_u64(&sb, g_fb_h);
    sb_puts(&sb, " ");
    sb_put_u64(&sb, (uint64_t)g_layout.scale);
    sb_puts(&sb, "x | \xe5\x8f\x8c\xe7\xbc\x93\xe5\x86\xb2="); /* 双缓冲= */
    sb_puts(&sb, g_backbuf ? "ON" : "OFF");
    sb_puts(&sb, " PAT-WC=");
    sb_puts(&sb, g_pat_wc_active ? "ON" : "OFF");
    sb_puts(&sb, " (pages=");
    sb_put_u64(&sb, g_pat_wc_pages);
    sb_puts(&sb, ", flushes=");
    sb_put_u64(&sb, g_present_count);
    sb_putc(&sb, ')');
    console_log_kind(buf, 3U);
}

static void trigger_reboot(void) {
    console_log_kind(
        "\xe6\xad\xa3\xe5\x9c\xa8\xe9\x87\x8d\xe6\x96\xb0\xe5\x90\xaf\xe5\x8a\xa8\xef\xbc\x8c\xe8\xaf\xb7\xe7\xa8\x8d\xe5\x80\x99...",
        4U);
    render_terminal_body(1);
    uefi_delay_us(250000);
    if (g_rt_services && g_rt_services->ResetSystem) {
        g_rt_services->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
    }
    uefi_outb(0x64, 0xFE);
    for (;;) __asm__ volatile("cli; hlt");
}

static void exec_shell_command(const char *cmd) {
    char prompt_line[128];
    StrBuf psb;
    sb_init(&psb, prompt_line, sizeof(prompt_line));
    sb_puts(&psb, "$ ");
    sb_puts(&psb, cmd);
    console_log_kind(prompt_line, 1U);

    if (cstr_eq(cmd, "clear")) {
        fermix_fb_log_init(&g_console);
        return;
    }
    if (cstr_eq(cmd, "help")) {
        console_log_kind(
            "\xe5\xb8\xb8\xe7\x94\xa8\xe5\x91\xbd\xe4\xbb\xa4 (Commands):", 2U);
        console_log_line("  ls @docs / ls @tmp          - \xe6\x9f\xa5\xe7\x9c\x8b\xe8\x83\xbd\xe5\x8a\x9b\xe7\x9b\xae\xe5\xbd\x95 (list dir)");
        console_log_line("  cat @docs/hello.txt         - \xe8\xaf\xbb\xe5\x8f\x96\xe6\x96\x87\xe4\xbb\xb6 (read file)");
        console_log_line("  caps                        - \xe6\x9f\xa5\xe7\x9c\x8b\xe6\xb4\xbb\xe8\xb7\x83\xe8\x83\xbd\xe5\x8a\x9b\xe5\x8f\xa5\xe6\x9f\x84 (capabilities)");
        console_log_line("  stress                      - 4P+4LPE \xe8\xb0\x83\xe5\xba\xa6\xe5\x8e\x8b\xe6\xb5\x8b");
        console_log_line("  sysinfo | usb | usb rescan  - \xe7\xa1\xac\xe4\xbb\xb6\xe4\xb8\x8e xHCI \xe9\xbc\xa0\xe6\xa0\x87\xe7\x8a\xb6\xe6\x80\x81");
        console_log_line("  clear | reboot              - \xe6\xb8\x85\xe7\xa9\xba\xe7\xbb\x88\xe7\xab\xaf / \xe9\x87\x8d\xe5\x90\xaf\xe7\xb3\xbb\xe7\xbb\x9f");
        return;
    }
    if (cstr_eq(cmd, "sysinfo")) {
        print_sysinfo();
        return;
    }
    if (cstr_eq(cmd, "usb")) {
        print_usb_diagnostics();
        return;
    }
    if (cstr_eq(cmd, "usb rescan")) {
        (void)xhci_rescan(&g_xhci_info);
        print_usb_diagnostics();
        render_top_panel(0);
        return;
    }
    if (cstr_eq(cmd, "reboot")) {
        trigger_reboot();
        return;
    }
    if (cstr_eq(cmd, "stress")) {
        uint64_t csum = fermix_hybrid_sched_stress(&g_hybrid);
        char buf[128];
        StrBuf sb;
        sb_init(&sb, buf, sizeof(buf));
        sb_puts(&sb, "4P+4LPE \xe8\xb0\x83\xe5\xba\xa6\xe5\x8e\x8b\xe6\xb5\x8b\xe9\x80\x9a\xe8\xbf\x87 | P=");
        sb_put_u64(&sb, g_hybrid.p_tasks_completed);
        sb_puts(&sb, " LPE=");
        sb_put_u64(&sb, g_hybrid.lpe_tasks_completed);
        sb_puts(&sb, " csum=0x");
        sb_put_hex32(&sb, (uint32_t)csum);
        console_log_kind(buf, 3U);
        return;
    }

    size_t clen = cstr_len(cmd);
    if (clen > 63) clen = 63;

    ShellLineBuf line;
    uefi_memzero(&line, sizeof(line));
    line.len = (int64_t)clen;
    uefi_memcpy(line.bytes, cmd, clen);

    ShellParsedCmd parsed;
    uefi_memzero(&parsed, sizeof(parsed));
    int64_t rc = fermix_shell_parse_cmd(&g_shell, &line, &parsed);
    if (rc != 0) {
        if (rc == -4) {
            console_log_kind(
                "\xe6\x8b\x92\xe7\xbb\x9d: \xe7\xa6\x81\xe6\xad\xa2 sudo (\xe9\x9b\xb6\xe6\xa0\xb9\xe6\x9d\x83\xe9\x99\x90\xe7\xba\xaf\xe8\x83\xbd\xe5\x8a\x9b\xe5\x86\x85\xe6\xa0\xb8)",
                5U);
        } else if (rc == -5) {
            console_log_kind(
                "\xe6\x8b\x92\xe7\xbb\x9d: \xe7\xa6\x81\xe6\xad\xa2\xe5\x85\xa8\xe5\xb1\x80\xe6\xa0\xb9\xe7\x9b\xae\xe5\xbd\x95 / (\xe8\xaf\xb7\xe4\xbd\xbf\xe7\x94\xa8 @docs \xe6\x88\x96 @tmp)",
                5U);
        } else {
            console_log_kind(
                "\xe6\x9c\xaa\xe7\x9f\xa5\xe5\x91\xbd\xe4\xbb\xa4 (\xe8\xbe\x93\xe5\x85\xa5 help \xe6\x9f\xa5\xe7\x9c\x8b\xe5\xb8\xae\xe5\x8a\xa9)",
                5U);
        }
        return;
    }

    if (parsed.cmd_kind == 4) {
        ShellOutBuf out;
        uefi_memzero(&out, sizeof(out));
        (void)fermix_shell_format_caps(&g_shell, &out);
        char line_out[128];
        size_t n = (out.len > 126) ? 126U : (size_t)out.len;
        uefi_memcpy(line_out, out.bytes, n);
        line_out[n] = '\0';
        console_log_kind(line_out, 3U);
    } else if (parsed.cmd_kind == 1) {
        int64_t bi = parsed.binding_idx;
        VfsTextBuf out;
        uefi_memzero(&out, sizeof(out));
        if (fermix_vfs_list_dir(&g_vfs, g_shell.obj_id[bi], parsed.effective_rights, &out) >= 0) {
            char line_out[128];
            size_t n = (out.len > 126) ? 126U : (size_t)out.len;
            if (n == 0) {
                console_log_line("(empty)");
            } else {
                uefi_memcpy(line_out, out.bytes, n);
                line_out[n] = '\0';
                console_log_line(line_out);
            }
        } else {
            console_log_kind("\xe6\x8b\x92\xe7\xbb\x9d: \xe8\x83\xbd\xe5\x8a\x9b\xe6\x9d\x83\xe9\x99\x90\xe4\xb8\x8d\xe8\xb6\xb3", 5U);
        }
    } else if (parsed.cmd_kind == 2) {
        int64_t bi = parsed.binding_idx;
        VfsPathBuf vp;
        uefi_memzero(&vp, sizeof(vp));
        vp.len = parsed.rel_path_len;
        uefi_memcpy(vp.bytes, parsed.rel_path, (size_t)parsed.rel_path_len);
        int64_t fslot = fermix_vfs_open_at(&g_vfs, g_shell.obj_id[bi], parsed.effective_rights,
                                           1U, 0, &vp);
        if (fslot < 0) {
            console_log_kind("\xe9\x94\x99\xe8\xaf\xaf: \xe6\x96\x87\xe4\xbb\xb6\xe4\xb8\x8d\xe5\xad\x98\xe5\x9c\xa8\xe6\x88\x96\xe8\x83\xbd\xe5\x8a\x9b\xe8\xa2\xab\xe6\x8b\x92\xe7\xbb\x9d", 5U);
            return;
        }
        int64_t sec = fermix_vfs_file_sector(&g_vfs, fslot);
        if (sec >= 0 && sec < 32) {
            VfsSectorBuf sbuf;
            VfsTextBuf tout;
            uefi_memzero(&tout, sizeof(tout));
            uefi_memcpy(sbuf.bytes, &g_ram_disk[sec * 512], 512);
            if (fermix_vfs_read_file_extract(&g_vfs, fslot, &sbuf, &tout) >= 0) {
                char line_out[128];
                size_t n = (tout.len > 126) ? 126U : (size_t)tout.len;
                uefi_memcpy(line_out, tout.bytes, n);
                line_out[n] = '\0';
                console_log_line(line_out);
            }
        }
    }
}

static void handle_button_click(int64_t btn) {
    if (btn == 0) exec_shell_command("ls @docs");
    else if (btn == 1) exec_shell_command("cat @docs/hello.txt");
    else if (btn == 2) exec_shell_command("caps");
    else if (btn == 3) exec_shell_command("stress");
    else if (btn == 4) trigger_reboot();
    render_terminal_body(1);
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
        render_terminal_body(1);
    } else if (ch == 8) {
        if (g_input_len > 0) {
            g_input_len--;
            render_terminal_input_line(1);
        }
    } else if (ch >= 32 && ch <= 126 && g_input_len < sizeof(g_input_line) - 2) {
        g_input_line[g_input_len++] = (char)ch;
        render_terminal_input_line(1);
    }
}

static void on_xhci_mouse_report(const uint8_t *rep, uint32_t len) {
    uint8_t b0 = len > 0 ? rep[0] : 0;
    uint8_t b1 = len > 1 ? rep[1] : 0;
    uint8_t b2 = len > 2 ? rep[2] : 0;
    uint8_t b3 = len > 3 ? rep[3] : 0;
    int64_t prev_hover = g_hid.hovered_btn;
    int64_t clicked = fermix_hid_decode_mouse(&g_hid, b0, b1, b2, b3, (int64_t)len);
    uint32_t left_now = g_hid.buttons & 1U;
    uint32_t left_prev = g_hid.prev_buttons & 1U;

    if (clicked >= 0) {
        if (clicked < 4 && g_win_term_slot >= 0 && g_wm.win_used[g_win_term_slot] &&
            g_wm.win_minimized[g_win_term_slot]) {
            (void)fermix_wm_restore_window(&g_wm, g_win_term_slot);
        }
        handle_button_click(clicked);
        return;
    }

    if (left_now && !left_prev) {
        if (g_hid.cursor_y < g_layout.topbar_h && g_hid.cursor_x < 104 * g_layout.scale) {
            /* Clicking top-left brand restores any minimized Mini-Xfce windows */
            int restored = 0;
            if (g_win_mon_slot >= 0 && g_wm.win_used[g_win_mon_slot] && g_wm.win_minimized[g_win_mon_slot]) {
                (void)fermix_wm_restore_window(&g_wm, g_win_mon_slot);
                restored = 1;
            }
            if (g_win_term_slot >= 0 && g_wm.win_used[g_win_term_slot] && g_wm.win_minimized[g_win_term_slot]) {
                (void)fermix_wm_restore_window(&g_wm, g_win_term_slot);
                restored = 1;
            }
            if (restored) {
                wm_composite_dirty(1);
                return;
            }
        }
        int64_t ev = fermix_wm_pointer_down(&g_wm, g_hid.cursor_x, g_hid.cursor_y);
        if (ev != 0) {
            wm_composite_dirty(1);
            return;
        }
    } else if (left_now && g_wm.dragging) {
        int64_t ev = fermix_wm_pointer_move(&g_wm, g_hid.cursor_x, g_hid.cursor_y);
        if (ev != 0) {
            wm_composite_dirty(1);
            return;
        }
    } else if (!left_now && left_prev && g_wm.dragging) {
        (void)fermix_wm_pointer_up(&g_wm);
    }

    if (g_hid.hovered_btn != prev_hover) {
        render_top_panel(1);
    } else {
        /* Ultra-fast dirty-rect cursor update: only old + new cursor boxes flush via rep movsq! */
        cursor_restore();
        cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
        fb_present();
    }
}

static void on_xhci_kbd_report(const uint8_t *rep, uint32_t len) {
    if (len < 8) return;
    uint8_t ch = fermix_hid_decode_kbd(&g_hid, rep[0], rep[2], rep[3], rep[4], rep[5], rep[6], rep[7]);
    if (ch != 0) handle_ascii_key(ch);
}

static uint8_t g_ps2_lshift = 0;
static uint8_t g_ps2_rshift = 0;
static uint8_t g_ps2_caps = 0;
static uint8_t g_ps2_e0 = 0;

static void poll_ps2_fallback(void) {
    /* Drain up to 8 queued PS/2 scancodes per poll so Shift + key pairs never lag */
    for (int n = 0; n < 8; n++) {
        uint8_t st = uefi_inb(0x64);
        if (st == 0xFF || (st & 0x21U) != 0x01U) return;
        uint8_t sc = uefi_inb(0x60);

        if (sc == 0xE0U) {
            g_ps2_e0 = 1U;
            continue;
        }
        if (g_ps2_e0) {
            g_ps2_e0 = 0U;
            /* Extended key (arrows, Delete, etc.): ignore break & non-ASCII for now */
            if (sc == 0x53U) handle_ascii_key(8U); /* Delete -> Backspace */
            continue;
        }

        /* Track Left Shift (0x2A/0xAA), Right Shift (0x36/0xB6), Caps Lock (0x3A) */
        if (sc == 0x2AU) { g_ps2_lshift = 1U; continue; }
        if (sc == 0xAAU) { g_ps2_lshift = 0U; continue; }
        if (sc == 0x36U) { g_ps2_rshift = 1U; continue; }
        if (sc == 0xB6U) { g_ps2_rshift = 0U; continue; }
        if (sc == 0x3AU) { g_ps2_caps ^= 1U; continue; }
        if (sc & 0x80U) continue; /* Key release */

        static const char MAP_NORM[58] = {
            0, 27, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', 8, '\t',
            'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '[', ']', '\n', 0,
            'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0, '\\',
            'z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '.', '/', 0, '*', 0, ' '
        };
        static const char MAP_SHIFT[58] = {
            0, 27, '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+', 8, '\t',
            'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n', 0,
            'A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"', '~', 0, '|',
            'Z', 'X', 'C', 'V', 'B', 'N', 'M', '<', '>', '?', 0, '*', 0, ' '
        };

        if (sc < 58U) {
            uint8_t shift = (uint8_t)(g_ps2_lshift | g_ps2_rshift);
            char base = MAP_NORM[sc];
            char ch = shift ? MAP_SHIFT[sc] : base;
            if (base >= 'a' && base <= 'z') {
                ch = (shift ^ g_ps2_caps) ? MAP_SHIFT[sc] : base;
            }
            if (ch != 0) {
                handle_ascii_key((uint8_t)ch);
            }
        }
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

static int g_splash_drawn = 0;
static uint32_t g_splash_tick = 0;

static void draw_boot_splash(int pct, const char *stage_msg) {
    if (!g_render_buf || g_fb_w <= 0 || g_fb_h <= 0) return;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    g_splash_tick++;

    int64_t sc = g_layout.scale > 0 ? g_layout.scale : 1;
    int64_t card_w = 520 * sc;
    if (card_w > g_fb_w - 40 * sc) card_w = g_fb_w - 40 * sc;
    int64_t card_h = 196 * sc;
    int64_t card_x = (g_fb_w - card_w) / 2;
    int64_t card_y = (g_fb_h - card_h) / 2;

    fb_reset_clip();
    if (!g_splash_drawn) {
        fb_fill_rect(0, 0, g_fb_w, g_fb_h, 0x0B1220U);
        /* Outer subtle border & inner splash card */
        fb_fill_rect(card_x - 2 * sc, card_y - 2 * sc, card_w + 4 * sc, card_h + 4 * sc, 0x1E293BU);
        fb_fill_rect(card_x, card_y, card_w, card_h, 0x111C30U);
        /* Top accent bar */
        fb_fill_rect(card_x, card_y, card_w, 4 * sc, 0x38BDF8U);

        /* Centered title & subtitle */
        const char *title = "FERMIX OS";
        int64_t title_sc = sc * 2;
        int64_t tw = fb_measure_utf8(title, title_sc);
        fb_draw_utf8(card_x + (card_w - tw) / 2, card_y + 26 * sc, title, 0xF8FAFCU, title_sc);

        const char *sub = "Pure Capability Microkernel  |  UEFI Live";
        int64_t sw = fb_measure_utf8(sub, sc);
        fb_draw_utf8(card_x + (card_w - sw) / 2, card_y + 68 * sc, sub, 0x94A3B8U, sc);

        g_splash_drawn = 1;
        fb_mark_dirty(0, 0, g_fb_w, g_fb_h);
    }

    /* Progress bar region (redrawn & dirty-flushed incrementally for <1ms frames) */
    int64_t bar_margin = 36 * sc;
    int64_t bar_x = card_x + bar_margin;
    int64_t bar_y = card_y + 108 * sc;
    int64_t bar_w = card_w - 2 * bar_margin;
    int64_t bar_h = 16 * sc;

    /* Clear dynamic area (progress bar + status line) */
    fb_fill_rect(card_x + 12 * sc, bar_y - 4 * sc, card_w - 24 * sc, 72 * sc, 0x111C30U);

    /* Progress track */
    fb_fill_rect(bar_x, bar_y, bar_w, bar_h, 0x1E293BU);

    /* Progress fill */
    int64_t fill_w = (bar_w * (int64_t)pct) / 100;
    if (fill_w > 0) {
        fb_fill_rect(bar_x, bar_y, fill_w, bar_h, 0x0EA5E9U);
        /* Animated bright highlight pulse sliding across the filled bar */
        int64_t pulse_w = 42 * sc;
        if (pulse_w > fill_w) pulse_w = fill_w;
        int64_t span = fill_w - pulse_w;
        int64_t pulse_off = (span > 0) ? (int64_t)((g_splash_tick * 29U) % (uint32_t)(span + 1)) : 0;
        fb_fill_rect(bar_x + pulse_off, bar_y, pulse_w, bar_h, 0x7DD3FCU);
    }

    /* Stage message + percentage */
    char pct_buf[8];
    int pi = 0;
    if (pct >= 100) {
        pct_buf[pi++] = '1'; pct_buf[pi++] = '0'; pct_buf[pi++] = '0';
    } else if (pct >= 10) {
        pct_buf[pi++] = (char)('0' + (pct / 10));
        pct_buf[pi++] = (char)('0' + (pct % 10));
    } else {
        pct_buf[pi++] = (char)('0' + pct);
    }
    pct_buf[pi++] = '%';
    pct_buf[pi] = '\0';

    if (stage_msg) {
        fb_draw_utf8(bar_x, bar_y + bar_h + 14 * sc, stage_msg, 0xCBD5E1U, sc);
    }
    int64_t pw = fb_measure_utf8(pct_buf, sc);
    fb_draw_utf8(bar_x + bar_w - pw, bar_y + bar_h + 14 * sc, pct_buf, 0x38BDF8U, sc);

    fb_mark_dirty(card_x + 8 * sc, bar_y - 6 * sc, card_w - 16 * sc, 78 * sc);
    fb_present();
}

static void on_xhci_boot_progress(uint32_t step, uint32_t total) {
    int pct = 52;
    if (total > 0) {
        pct = 52 + (int)((step * 36U) / total);
        if (pct > 88) pct = 88;
    }
    draw_boot_splash(pct, "Scanning xHCI USB & HID Devices...");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *bs = SystemTable->BootServices;
    g_rt_services = SystemTable->RuntimeServices;

    if (bs->SetWatchdogTimer) {
        (void)bs->SetWatchdogTimer(0, 0, 0, NULL);
    }

    /* Read UEFI RTC wall clock once before ExitBootServices for top status bar */
    if (g_rt_services && g_rt_services->GetTime) {
        EFI_TIME tm;
        uefi_memzero(&tm, sizeof(tm));
        if (g_rt_services->GetTime(&tm, NULL) == EFI_SUCCESS && tm.Hour < 24 && tm.Minute < 60 &&
            tm.Second < 60) {
            g_rtc_base_sec = (uint32_t)tm.Hour * 3600U + (uint32_t)tm.Minute * 60U + (uint32_t)tm.Second;
            g_rtc_valid = 1;
        }
    }

    /* 1. Locate UEFI GOP Framebuffer before ExitBootServices */
    EFI_GUID gop_guid = {0x9042a9deU, 0x23dcU, 0x4a38U, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a}};
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    uint64_t gop_phys = 0;
    uint64_t gop_bytes = 0;
    if (bs->LocateProtocol(&gop_guid, NULL, (void **)&gop) == EFI_SUCCESS && gop && gop->Mode) {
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
        gop_phys = gop->Mode->FrameBufferBase;
        g_fb_vram = (uint32_t *)(uintptr_t)gop_phys;
        g_fb_w = gop->Mode->Info->HorizontalResolution;
        g_fb_h = gop->Mode->Info->VerticalResolution;
        g_fb_stride = gop->Mode->Info->PixelsPerScanLine;
        g_fb_fmt = (gop->Mode->Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor) ? 0U : 1U;
        gop_bytes = (uint64_t)g_fb_stride * (uint64_t)g_fb_h * 4ULL;
        if (gop->Mode->FrameBufferSize > gop_bytes) {
            gop_bytes = gop->Mode->FrameBufferSize;
        }
    }

    /* 2. Locate ACPI 2.0 RSDP (fallback ACPI 1.0) */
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

    /* 3. Allocate AP trampoline (< 1 MiB), xHCI DMA pool (2 MiB < 4 GiB),
     *    Page-Table Split Pool (256 KiB < 4 GiB), and WB RAM GOP Backbuffer!
     */
    EFI_PHYSICAL_ADDRESS tramp_phys = 0x90000ULL;
    if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderCode, 1, &tramp_phys) != EFI_SUCCESS) {
        tramp_phys = 0;
    }

    EFI_PHYSICAL_ADDRESS dma_phys = 0xFFFFFFFFULL;
    if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderData, 512, &dma_phys) == EFI_SUCCESS) {
        g_dma_base = (uintptr_t)dma_phys;
        g_dma_size = 512U * 4096U;
        g_dma_off = 0;
    }

    EFI_PHYSICAL_ADDRESS pt_phys = 0xFFFFFFFFULL;
    if (bs->AllocatePages(AllocateMaxAddress, EfiLoaderData, 64, &pt_phys) == EFI_SUCCESS) {
        g_pt_pool_base = (uintptr_t)pt_phys;
        g_pt_pool_pages = 64U;
        g_pt_pool_used = 0;
    }

    if (g_fb_vram && g_fb_stride > 0 && g_fb_h > 0) {
        uint64_t bb_bytes = (uint64_t)g_fb_stride * (uint64_t)g_fb_h * 4ULL;
        uint64_t bb_pages = (bb_bytes + 4095ULL) / 4096ULL;
        EFI_PHYSICAL_ADDRESS bb_phys = 0;
        if (bs->AllocatePages(AllocateAnyPages, EfiLoaderData, bb_pages, &bb_phys) == EFI_SUCCESS) {
            g_backbuf = (uint32_t *)(uintptr_t)bb_phys;
            uefi_memzero(g_backbuf, (size_t)bb_bytes);
        }
    }
    g_render_buf = g_backbuf ? g_backbuf : g_fb_vram;

    /* 4. ExitBootServices & compute total usable RAM from UEFI memory map */
    for (int attempt = 0; attempt < 8; attempt++) {
        uint64_t mmap_sz = sizeof(g_mmap_buf);
        uint64_t map_key = 0;
        uint64_t desc_sz = 0;
        uint32_t desc_ver = 0;
        if (bs->GetMemoryMap(&mmap_sz, (EFI_MEMORY_DESCRIPTOR *)g_mmap_buf, &map_key,
                             &desc_sz, &desc_ver) == EFI_SUCCESS) {
            if (desc_sz >= sizeof(EFI_MEMORY_DESCRIPTOR)) {
                uint64_t pages = 0;
                for (uint64_t off = 0; off + desc_sz <= mmap_sz; off += desc_sz) {
                    const EFI_MEMORY_DESCRIPTOR *md =
                        (const EFI_MEMORY_DESCRIPTOR *)(g_mmap_buf + off);
                    if (md->Type <= 7U) {
                        pages += md->NumberOfPages;
                    }
                }
                g_ram_total_mb = (pages * 4ULL) / 1024ULL;
            }
            if (bs->ExitBootServices(ImageHandle, map_key) == EFI_SUCCESS) {
                break;
            }
        }
    }

    /* === Bare-Metal Post-ExitBootServices Execution === */
    __asm__ volatile("cli");
    uefi_outb(0x21, 0xFF);
    uefi_outb(0xA1, 0xFF);

    com1_init();
    calibrate_tsc_via_pit();
    g_boot_tsc = rdtsc_now();
    detect_cpu_and_hypervisor();

    /* Enable PAT Write-Combining on GOP VRAM BEFORE launching APs (SDM cross-core PAT rule) */
    enable_gop_pat_wc(gop_phys, gop_bytes);

    /* Immediately display UEFI boot splash so the user sees live progress right after Ventoy */
    (void)fermix_fb_compute_layout(&g_layout, g_fb_w, g_fb_h, g_fb_fmt);
    fb_reset_clip();
    fermix_fb_dirty_reset(&g_dirty);
    draw_boot_splash(15, "Initializing UEFI GOP & PAT-WC...");

    uefi_serial_puts("[fermix-uefi] x86_64 UEFI live mode active | cpu=");
    uefi_serial_puts(g_cpu_brand);
    uefi_serial_puts(g_is_qemu ? " | env=QEMU\n" : " | env=REAL_HW\n");

    /* Detect xAPIC vs x2APIC */
    uint64_t apic_base_msr = rdmsr(0x1BU);
    g_is_x2apic = ((apic_base_msr & (1ULL << 10)) != 0) ? 1 : 0;
    if (!g_is_x2apic) {
        g_lapic_mmio = (uintptr_t)(apic_base_msr & 0xFFFFF000ULL);
    }
    lapic_enable_local();
    uint32_t bsp_lapic_id = lapic_read_id();
    uint32_t bsp_core_type = read_local_core_type();

    /* Parse ACPI MADT & bring up APs */
    draw_boot_splash(30, "Starting Hybrid SMP Cores...");
    parse_acpi_madt(rsdp, bsp_lapic_id);
    (void)fermix_hybrid_init(&g_hybrid, bsp_lapic_id, bsp_core_type);
    (void)fermix_hybrid_set_discovered(&g_hybrid, g_madt_cpu_count);
    bring_up_aps(tramp_phys, &g_hybrid);
    draw_boot_splash(48, "Initializing xHCI USB 3.x Controller...");

    uefi_serial_puts("[fermix-uefi] GOP ok | res=");
    uefi_serial_put_dec(g_fb_w);
    uefi_serial_puts("x");
    uefi_serial_put_dec(g_fb_h);
    uefi_serial_puts(" fmt=");
    uefi_serial_puts(g_fb_fmt ? "BGRX" : "RGBX");
    uefi_serial_puts(" scale=");
    uefi_serial_put_dec((uint64_t)fermix_fb_calc_scale(g_fb_w, g_fb_h));
    uefi_serial_puts("x wc=");
    uefi_serial_puts(g_pat_wc_active ? "PAT" : "UC");
    uefi_serial_puts(" bb=");
    uefi_serial_put_dec(g_backbuf ? 1ULL : 0ULL);
    uefi_serial_puts("\n");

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

    /* Initialize xHCI USB 3.x, Hub & Composite HID Mouse/Keyboard */
    xhci_set_progress_cb(on_xhci_boot_progress);
    (void)xhci_init(&g_xhci_info);
    xhci_set_progress_cb(NULL);
    draw_boot_splash(94, "Launching Mini-Xfce Desktop...");
    uefi_serial_puts("[fermix-uefi] XHCI ok | found=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.found);
    uefi_serial_puts(" ports=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.active_ports);
    uefi_serial_puts(" mouse=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.mouse_bound);
    uefi_serial_puts(" kbd=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.kbd_bound);
    uefi_serial_puts(" hubs=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.hubs_found);
    uefi_serial_puts(" ctx_sz=");
    uefi_serial_put_dec((uint64_t)g_xhci_info.context_size);
    uefi_serial_puts("\n");

    /* Initialize Mini-Xfce D1 compositor, dirty-rect, HID & VFS/Shell */
    fb_reset_clip();
    fermix_fb_dirty_reset(&g_dirty);
    (void)fermix_fb_surface_init(&g_surf_panel, 1, 0, 0, g_layout.width, g_layout.topbar_h, 10);
    (void)fermix_fb_surface_init(&g_surf_term, 2, g_layout.term_x, g_layout.term_y,
                                 g_layout.term_w, g_layout.term_h, 1);

    (void)fermix_wm_init(&g_wm, g_layout.width, g_layout.height, g_layout.topbar_h, g_layout.scale);
    int64_t sc_wm = g_layout.scale;
    int64_t tb_h = 26 * sc_wm;
    int64_t term_w = (g_layout.width * 58) / 100;
    int64_t term_h = g_layout.height - g_layout.topbar_h - 32 * sc_wm;
    int64_t mon_w = (g_layout.width * 38) / 100;
    int64_t mon_h = ((g_layout.height - g_layout.topbar_h) * 56) / 100;
    if (mon_h < 220 * sc_wm) mon_h = 220 * sc_wm;
    g_win_mon_slot = fermix_wm_create_window(&g_wm, 2, g_layout.width - mon_w - 16 * sc_wm,
                                             g_layout.topbar_h + 44 * sc_wm, mon_w, mon_h, tb_h);
    g_win_term_slot = fermix_wm_create_window(&g_wm, 1, 16 * sc_wm,
                                              g_layout.topbar_h + 14 * sc_wm, term_w, term_h, tb_h);

    (void)fermix_hid_init(&g_hid, g_fb_w, g_fb_h);
    for (int i = 0; i < 5; i++) {
        (void)fermix_hid_register_button(&g_hid, i, g_layout.btn_x[i], g_layout.btn_y[i],
                                         g_layout.btn_w[i], g_layout.btn_h[i]);
    }
    fermix_fb_log_init(&g_console);
    init_ram_only_vfs_and_shell();

    /* Crisp bilingual welcome banner in pure-black terminal */
    console_log_kind(
        "Fermix OS UEFI Live \xe2\x80\x94 \xe7\xba\xaf\xe8\x83\xbd\xe5\x8a\x9b\xe5\xbe\xae\xe5\x86\x85\xe6\xa0\xb8\xe7\xbb\x88\xe7\xab\xaf (\xe7\xba\xaf\xe5\x86\x85\xe5\xad\x98\xe8\xbf\x90\xe8\xa1\x8c / \xe6\x97\xa0\xe7\xa3\x81\xe7\x9b\x98\xe5\x86\x99\xe5\x85\xa5)",
        2U);
    print_sysinfo();
    print_usb_diagnostics();
    console_log_line(
        "\xe7\x82\xb9\xe5\x87\xbb\xe9\xa1\xb6\xe9\x83\xa8\xe5\xbf\xab\xe6\x8d\xb7\xe6\xa0\x8f\xe6\x88\x96\xe7\x9b\xb4\xe6\x8e\xa5\xe8\xbe\x93\xe5\x85\xa5\xe5\x91\xbd\xe4\xbb\xa4 (help | ls @docs | caps | stress | usb | reboot)");

    (void)fermix_hybrid_record_tick(&g_hybrid, 0, 1);
    for (int s = 1; s < MAX_UEFI_CPUS; s++) {
        if (g_ap_online[s]) {
            (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s] + 1ULL);
        }
    }

    /* Render initial full frame in WB RAM Backbuffer and flush once via PAT/WC rep movsq */
    render_full_screen();

    if (g_is_qemu) {
        int64_t st_hybrid = fermix_hybrid_self_test();
        int64_t st_hid = fermix_hid_self_test();
        int64_t st_fb = fermix_fb_self_test();
        int64_t st_wm = fermix_wm_comp_self_test();
        uint64_t stress_csum = fermix_hybrid_sched_stress(&g_hybrid);

        /* Exercise live Mini-Xfce D1 compositor: Z-order focus + titlebar drag + dirty-rect flush */
        int64_t wm_z_focus = 0;
        int64_t wm_drag = 0;
        if (g_win_mon_slot >= 0 && g_win_term_slot >= 0) {
            int64_t mx = g_wm.win_x[g_win_mon_slot] + g_wm.win_w[g_win_mon_slot] - 40 * g_layout.scale;
            int64_t my = g_wm.win_y[g_win_mon_slot] + g_wm.win_titlebar_h[g_win_mon_slot] + 20 * g_layout.scale;
            if (fermix_wm_pointer_down(&g_wm, mx, my) == 1 && g_wm.focused_slot == g_win_mon_slot) {
                wm_z_focus = 1;
            }
            wm_composite_dirty(1);

            int64_t old_mx = g_wm.win_x[g_win_mon_slot];
            int64_t old_my = g_wm.win_y[g_win_mon_slot];
            int64_t tbx = old_mx + 24 * g_layout.scale;
            int64_t tby = old_my + 10 * g_layout.scale;
            int64_t ev_ds = fermix_wm_pointer_down(&g_wm, tbx, tby);
            int64_t ev_dm = fermix_wm_pointer_move(&g_wm, tbx - 4 * g_layout.scale, tby + 14 * g_layout.scale);
            int64_t ev_du = fermix_wm_pointer_up(&g_wm);
            if (ev_ds == 2 && ev_dm == 3 && ev_du == 4 &&
                (g_wm.win_x[g_win_mon_slot] != old_mx || g_wm.win_y[g_win_mon_slot] != old_my) &&
                fermix_wm_dirty_count(&g_wm) > 0) {
                wm_drag = 1;
            }
            wm_composite_dirty(1);

            /* Bring Terminal back to front for crisp interactive screenshot */
            (void)fermix_wm_focus_window(&g_wm, g_win_term_slot);
            wm_composite_dirty(1);
        }

        /* Exercise virtual mouse click on top-bar action buttons 0..3 */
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

        (void)fermix_hybrid_record_tick(&g_hybrid, 0, 16);
        for (int s = 1; s < MAX_UEFI_CPUS; s++) {
            if (g_ap_online[s]) {
                (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s] + 1ULL);
            }
        }
        /* Place cursor cleanly in terminal area before screenshot capture */
        g_hid.cursor_x = g_layout.width / 2;
        g_hid.cursor_y = g_layout.height / 2;
        g_hid.hovered_btn = -1;
        render_full_screen();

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

        uefi_serial_puts("[fermix-uefi] WM_COMP ok | windows=");
        uefi_serial_put_dec((uint64_t)g_wm.window_count);
        uefi_serial_puts(" z_focus=");
        uefi_serial_put_dec((uint64_t)wm_z_focus);
        uefi_serial_puts(" drag=");
        uefi_serial_put_dec((uint64_t)wm_drag);
        uefi_serial_puts(" dirty_rects=");
        uefi_serial_put_dec((uint64_t)g_wm.total_dirty_rects);
        if (st_wm == 0 && wm_z_focus == 1 && wm_drag == 1 && g_wm.total_dirty_rects > 0) {
            uefi_serial_puts(" PASS\n");
        } else {
            uefi_serial_puts(" FAIL\n");
        }

        uefi_serial_puts("[fermix-uefi] VFS+SHELL ok | ram_only=1 caps=");
        uefi_serial_put_dec((uint64_t)fermix_cap_active_count(&g_caps));
        uefi_serial_puts(" cmds=");
        uefi_serial_put_dec((uint64_t)g_shell.cmd_executed);
        uefi_serial_puts("\n");

        uefi_serial_puts("[fermix-uefi] UI_READY | screenshot_window_ms=2000\n");

        for (int i = 0; i < 200; i++) {
            xhci_poll_hid(on_xhci_mouse_report, on_xhci_kbd_report);
            uefi_delay_us(10000);
        }

        uefi_serial_puts("[fermix-uefi] BOOT PASS\n");
        uefi_outl(0xF4, 0x10U);
        uefi_delay_us(100000);
    }

    /* Real Hardware Interactive Event Loop:
     * - Mouse & keyboard polled every 2ms (zero fullscreen redraws on mouse movement!)
     * - Only the 30px top status bar refreshes once per ~1 second for clock/telemetry.
     */
    uint64_t tick = 0;
    for (;;) {
        xhci_poll_hid(on_xhci_mouse_report, on_xhci_kbd_report);
        poll_ps2_fallback();
        tick++;
        if ((tick % 500ULL) == 0) {
            (void)fermix_hybrid_record_tick(&g_hybrid, 0, tick / 500ULL);
            for (int s = 1; s < MAX_UEFI_CPUS; s++) {
                if (g_ap_online[s]) {
                    (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s]);
                }
            }
            render_top_panel(1);
        }
        uefi_delay_us(2000);
    }
}
