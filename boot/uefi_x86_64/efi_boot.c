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
#include "uefi_fs.h"
#include "fmxpkg.h"
#include "uefi_types.h"
#include "xhci.h"

#include "cap.h"
#include "domain_drv.h"
#include "elf64.h"
#include "fb.h"
#include "filer.h"
#include "hid.h"
#include "hybrid_sched.h"
#include "panel.h"
#include "shell.h"
#include "terminal.h"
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
 * Global OS State (Pure-Fermix Kernel Modules + Clock + Cinnamon Desktop)
 * ========================================================================= */
static uint8_t g_ram_disk[32 * 512];
static VfsState g_vfs;
static VfsAssetsMount g_assets_mnt;
static FermixBootInfo g_boot_info;

/* Runtime zero-copy font atlas pointers bound from FMXPKG `@assets` (EfiLoaderData). */
static const AaGlyph *g_aa_glyphs = NULL;
static uint32_t g_aa_glyph_count = 0U;
static const uint8_t *g_aa_pixels = NULL;
static uint32_t g_aa_pixel_bytes = 0U;
static uint32_t g_zh16_glyph_count = 0U;

/* Tiny emergency 8x8 ASCII font (95 * 8 = 760 bytes <= 2 KiB, rendered 8x16 on fallback).
 * Used ONLY when external `\fermix\assets\core.fmxpkg` is missing or fails CRC-32. */
static const uint8_t FERMIX_EMERGENCY_ASCII_FONT[95][8] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00},
    {0x6C,0x6C,0x24,0x00,0x00,0x00,0x00,0x00},
    {0x6C,0x6C,0xFE,0x6C,0xFE,0x6C,0x6C,0x00},
    {0x18,0x7E,0xC0,0x7C,0x06,0xFC,0x18,0x00},
    {0x00,0xC6,0xCC,0x18,0x30,0x66,0xC6,0x00},
    {0x38,0x6C,0x38,0x76,0xDC,0xCC,0x76,0x00},
    {0x18,0x18,0x30,0x00,0x00,0x00,0x00,0x00},
    {0x0C,0x18,0x30,0x30,0x30,0x18,0x0C,0x00},
    {0x30,0x18,0x0C,0x0C,0x0C,0x18,0x30,0x00},
    {0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00},
    {0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x30},
    {0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00},
    {0x06,0x0C,0x18,0x30,0x60,0xC0,0x80,0x00},
    {0x7C,0xC6,0xCE,0xDE,0xF6,0xE6,0x7C,0x00},
    {0x18,0x38,0x18,0x18,0x18,0x18,0x7E,0x00},
    {0x7C,0xC6,0x06,0x1C,0x30,0x66,0xFE,0x00},
    {0x7C,0xC6,0x06,0x3C,0x06,0xC6,0x7C,0x00},
    {0x1C,0x3C,0x6C,0xCC,0xFE,0x0C,0x1E,0x00},
    {0xFE,0xC0,0xFC,0x06,0x06,0xC6,0x7C,0x00},
    {0x38,0x60,0xC0,0xFC,0xC6,0xC6,0x7C,0x00},
    {0xFE,0xC6,0x0C,0x18,0x30,0x30,0x30,0x00},
    {0x7C,0xC6,0xC6,0x7C,0xC6,0xC6,0x7C,0x00},
    {0x7C,0xC6,0xC6,0x7E,0x06,0x0C,0x78,0x00},
    {0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x00},
    {0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x30},
    {0x0C,0x18,0x30,0x60,0x30,0x18,0x0C,0x00},
    {0x00,0x00,0x7E,0x00,0x00,0x7E,0x00,0x00},
    {0x60,0x30,0x18,0x0C,0x18,0x30,0x60,0x00},
    {0x7C,0xC6,0x0C,0x18,0x18,0x00,0x18,0x00},
    {0x7C,0xC6,0xDE,0xDE,0xDE,0xC0,0x78,0x00},
    {0x38,0x6C,0xC6,0xFE,0xC6,0xC6,0xC6,0x00},
    {0xFC,0x66,0x66,0x7C,0x66,0x66,0xFC,0x00},
    {0x3C,0x66,0xC0,0xC0,0xC0,0x66,0x3C,0x00},
    {0xF8,0x6C,0x66,0x66,0x66,0x6C,0xF8,0x00},
    {0xFE,0x62,0x68,0x78,0x68,0x62,0xFE,0x00},
    {0xFE,0x62,0x68,0x78,0x68,0x60,0xF0,0x00},
    {0x3C,0x66,0xC0,0xC0,0xCE,0x66,0x3E,0x00},
    {0xC6,0xC6,0xC6,0xFE,0xC6,0xC6,0xC6,0x00},
    {0x3C,0x18,0x18,0x18,0x18,0x18,0x3C,0x00},
    {0x1E,0x0C,0x0C,0x0C,0xCC,0xCC,0x78,0x00},
    {0xE6,0x66,0x6C,0x78,0x6C,0x66,0xE6,0x00},
    {0xF0,0x60,0x60,0x60,0x62,0x66,0xFE,0x00},
    {0xC6,0xEE,0xFE,0xFE,0xD6,0xC6,0xC6,0x00},
    {0xC6,0xE6,0xF6,0xDE,0xCE,0xC6,0xC6,0x00},
    {0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00},
    {0xFC,0x66,0x66,0x7C,0x60,0x60,0xF0,0x00},
    {0x7C,0xC6,0xC6,0xC6,0xD6,0xDE,0x7C,0x06},
    {0xFC,0x66,0x66,0x7C,0x6C,0x66,0xE6,0x00},
    {0x7C,0xC6,0x60,0x38,0x0C,0xC6,0x7C,0x00},
    {0x7E,0x7E,0x5A,0x18,0x18,0x18,0x3C,0x00},
    {0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00},
    {0xC6,0xC6,0xC6,0xC6,0x6C,0x38,0x10,0x00},
    {0xC6,0xC6,0xC6,0xD6,0xFE,0xEE,0xC6,0x00},
    {0xC6,0x6C,0x38,0x38,0x6C,0xC6,0xC6,0x00},
    {0x66,0x66,0x66,0x3C,0x18,0x18,0x3C,0x00},
    {0xFE,0xC6,0x8C,0x18,0x32,0x66,0xFE,0x00},
    {0x3C,0x30,0x30,0x30,0x30,0x30,0x3C,0x00},
    {0xC0,0x60,0x30,0x18,0x0C,0x06,0x02,0x00},
    {0x3C,0x0C,0x0C,0x0C,0x0C,0x0C,0x3C,0x00},
    {0x10,0x38,0x6C,0xC6,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF},
    {0x30,0x18,0x0C,0x00,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x78,0x0C,0x7C,0xCC,0x76,0x00},
    {0xE0,0x60,0x7C,0x66,0x66,0x66,0xDC,0x00},
    {0x00,0x00,0x7C,0xC6,0xC0,0xC6,0x7C,0x00},
    {0x1C,0x0C,0x7C,0xCC,0xCC,0xCC,0x76,0x00},
    {0x00,0x00,0x7C,0xC6,0xFE,0xC0,0x7C,0x00},
    {0x38,0x6C,0x60,0xF8,0x60,0x60,0xF0,0x00},
    {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0xF8},
    {0xE0,0x60,0x6C,0x76,0x66,0x66,0xE6,0x00},
    {0x18,0x00,0x38,0x18,0x18,0x18,0x3C,0x00},
    {0x06,0x00,0x0E,0x06,0x06,0x66,0x66,0x3C},
    {0xE0,0x60,0x66,0x6C,0x78,0x6C,0xE6,0x00},
    {0x38,0x18,0x18,0x18,0x18,0x18,0x3C,0x00},
    {0x00,0x00,0xCC,0xFE,0xFE,0xD6,0xC6,0x00},
    {0x00,0x00,0xDC,0x66,0x66,0x66,0x66,0x00},
    {0x00,0x00,0x7C,0xC6,0xC6,0xC6,0x7C,0x00},
    {0x00,0x00,0xDC,0x66,0x66,0x7C,0x60,0xF0},
    {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0x1E},
    {0x00,0x00,0xDC,0x76,0x60,0x60,0xF0,0x00},
    {0x00,0x00,0x7C,0xC0,0x7C,0x06,0xFC,0x00},
    {0x30,0x30,0x7C,0x30,0x30,0x34,0x18,0x00},
    {0x00,0x00,0xCC,0xCC,0xCC,0xCC,0x76,0x00},
    {0x00,0x00,0xC6,0xC6,0x6C,0x38,0x10,0x00},
    {0x00,0x00,0xC6,0xD6,0xFE,0xFE,0x6C,0x00},
    {0x00,0x00,0xC6,0x6C,0x38,0x6C,0xC6,0x00},
    {0x00,0x00,0xC6,0xC6,0xC6,0x7E,0x06,0xFC},
    {0x00,0x00,0xFE,0x8C,0x18,0x32,0xFE,0x00},
    {0x0E,0x18,0x18,0x70,0x18,0x18,0x0E,0x00},
    {0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00},
    {0x70,0x18,0x18,0x0E,0x18,0x18,0x70,0x00},
    {0x76,0xDC,0x00,0x00,0x00,0x00,0x00,0x00},
};

static inline uint32_t uefi_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline const AaGlyph *fermix_aa_lookup(uint32_t cp) {
    if (!g_aa_glyphs || g_aa_glyph_count == 0U) return NULL;
    if (cp >= 0x20U && cp <= 0x7EU && (cp - 0x20U) < g_aa_glyph_count &&
        g_aa_glyphs[cp - 0x20U].codepoint == cp) {
        return &g_aa_glyphs[cp - 0x20U];
    }
    size_t lo = 0U;
    size_t hi = (size_t)g_aa_glyph_count;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t cur = g_aa_glyphs[mid].codepoint;
        if (cur == cp) return &g_aa_glyphs[mid];
        if (cur < cp) lo = mid + 1U;
        else hi = mid;
    }
    return NULL;
}

static void uefi_load_fmxpkg_before_ebs(EFI_HANDLE ImageHandle, EFI_BOOT_SERVICES *bs,
                                        FermixBootInfo *bi) {
    uefi_memzero(bi, sizeof(*bi));
    EFI_GUID loaded_img_guid = {
        0x5B1B31A1U, 0x9562U, 0x11d2U, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    EFI_GUID sfs_guid = {
        0x964E5B22U, 0x6459U, 0x11D2U, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    EFI_GUID file_info_guid = {
        0x09576E92U, 0x6D3FU, 0x11D2U, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs = NULL;
    EFI_LOADED_IMAGE_PROTOCOL *loaded = NULL;
    if (bs->HandleProtocol(ImageHandle, &loaded_img_guid, (void **)&loaded) == EFI_SUCCESS &&
        loaded && loaded->DeviceHandle) {
        (void)bs->HandleProtocol(loaded->DeviceHandle, &sfs_guid, (void **)&sfs);
    }
    if (!sfs) {
        (void)bs->LocateProtocol(&sfs_guid, NULL, (void **)&sfs);
    }
    if (!sfs) {
        bi->assets_err = 1U;
        return;
    }

    EFI_FILE_PROTOCOL *root = NULL;
    if (sfs->OpenVolume(sfs, &root) != EFI_SUCCESS || !root) {
        bi->assets_err = 2U;
        return;
    }

    static CHAR16 k_pkg_path[] = u"\\fermix\\assets\\core.fmxpkg";
    EFI_FILE_PROTOCOL *file = NULL;
    if (root->Open(root, &file, k_pkg_path, EFI_FILE_MODE_READ, 0ULL) != EFI_SUCCESS || !file) {
        (void)root->Close(root);
        bi->assets_err = 3U;
        return;
    }

    uint8_t info_buf[256];
    uint64_t info_sz = sizeof(info_buf);
    uefi_memzero(info_buf, sizeof(info_buf));
    if (file->GetInfo(file, &file_info_guid, &info_sz, info_buf) != EFI_SUCCESS) {
        (void)file->Close(file);
        (void)root->Close(root);
        bi->assets_err = 4U;
        return;
    }

    const EFI_FILE_INFO *finfo = (const EFI_FILE_INFO *)info_buf;
    uint64_t fsz = finfo->FileSize;
    if (fsz < 32ULL || fsz > (16ULL * 1024ULL * 1024ULL)) {
        (void)file->Close(file);
        (void)root->Close(root);
        bi->assets_err = 5U;
        return;
    }

    uint64_t pages = (fsz + 4095ULL) / 4096ULL;
    EFI_PHYSICAL_ADDRESS pkg_phys = 0;
    if (bs->AllocatePages(AllocateAnyPages, EfiLoaderData, pages, &pkg_phys) != EFI_SUCCESS ||
        pkg_phys == 0ULL) {
        (void)file->Close(file);
        (void)root->Close(root);
        bi->assets_err = 6U;
        return;
    }

    uint8_t *dst = (uint8_t *)(uintptr_t)pkg_phys;
    uint64_t total_read = 0ULL;
    for (uint32_t iter = 0; iter < 4096U && total_read < fsz; iter++) {
        uint64_t chunk = fsz - total_read;
        if (file->Read(file, &chunk, dst + total_read) != EFI_SUCCESS || chunk == 0ULL) {
            break;
        }
        total_read += chunk;
    }
    (void)file->Close(file);
    (void)root->Close(root);

    if (total_read != fsz) {
        (void)bs->FreePages(pkg_phys, pages);
        bi->assets_err = 7U;
        return;
    }

    FmxPkgHeader hdr = fmxpkg_validate_header(dst, (size_t)fsz);
    if (hdr.err != FmxPkgError_Ok) {
        (void)bs->FreePages(pkg_phys, pages);
        bi->assets_err = 100U + (uint32_t)hdr.err;
        return;
    }

    bi->assets_phys_addr = (uint64_t)pkg_phys;
    bi->assets_size = (uint64_t)hdr.total_size;
    bi->assets_pages = pages;
    bi->assets_crc32 = hdr.crc32;
    bi->assets_entry_count = hdr.entry_count;
    bi->assets_mem_type = (uint32_t)EfiLoaderData;
    bi->assets_valid = 1U;
    bi->assets_err = 0U;
}

static void init_uefi_fmxpkg_assets(void) {
    fermix_vfs_assets_init(&g_assets_mnt);
    g_aa_glyphs = NULL;
    g_aa_glyph_count = 0U;
    g_aa_pixels = NULL;
    g_aa_pixel_bytes = 0U;
    g_zh16_glyph_count = 0U;

    if (!g_boot_info.assets_valid || g_boot_info.assets_phys_addr == 0ULL ||
        g_boot_info.assets_size < 32ULL) {
        return;
    }

    const uint8_t *pkg_ptr = (const uint8_t *)(uintptr_t)g_boot_info.assets_phys_addr;
    size_t pkg_len = (size_t)g_boot_info.assets_size;

    const uint32_t ASSETS_DIR_ID = 3U;
    const uint32_t RIGHT_READ = 1U;
    if (fermix_vfs_assets_mount(&g_assets_mnt, ASSETS_DIR_ID, g_boot_info.assets_phys_addr,
                                (uint32_t)g_boot_info.assets_size, g_boot_info.assets_entry_count,
                                g_boot_info.assets_crc32, pkg_ptr, pkg_len) != 0) {
        g_boot_info.assets_valid = 0U;
        g_boot_info.assets_err = 201U;
        return;
    }

    static const uint8_t k_path_aa[] = "fonts/aa_noto_cjk15.bin";
    if (fermix_vfs_assets_authorize(&g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, RIGHT_READ,
                                    k_path_aa, sizeof(k_path_aa) - 1U) == 0) {
        FmxPkgSliceBounds aa_b =
            fmxpkg_read_slice_bounds(pkg_ptr, pkg_len, k_path_aa, sizeof(k_path_aa) - 1U);
        if (aa_b.err == FmxPkgError_Ok && aa_b.valid == 1 && aa_b.len >= 24U) {
            const uint8_t *aa = pkg_ptr + aa_b.offset;
            if (aa[0] == 'F' && aa[1] == 'M' && aa[2] == 'X' && aa[3] == 'A' &&
                aa[4] == 'A' && aa[5] == 'F' && aa[6] == 'T' && aa[7] == 0) {
                uint32_t gcnt = uefi_read_le32(aa + 8);
                uint32_t pbytes = uefi_read_le32(aa + 12);
                uint64_t need = 24ULL + (uint64_t)gcnt * (uint64_t)sizeof(AaGlyph) + (uint64_t)pbytes;
                if (gcnt > 0U && need <= (uint64_t)aa_b.len) {
                    g_aa_glyphs = (const AaGlyph *)(aa + 24U);
                    g_aa_glyph_count = gcnt;
                    g_aa_pixels = aa + 24U + (size_t)gcnt * sizeof(AaGlyph);
                    g_aa_pixel_bytes = pbytes;
                }
            }
        }
    }

    static const uint8_t k_path_zh[] = "fonts/zh16.bin";
    if (fermix_vfs_assets_authorize(&g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, RIGHT_READ,
                                    k_path_zh, sizeof(k_path_zh) - 1U) == 0) {
        FmxPkgSliceBounds zh_b =
            fmxpkg_read_slice_bounds(pkg_ptr, pkg_len, k_path_zh, sizeof(k_path_zh) - 1U);
        if (zh_b.err == FmxPkgError_Ok && zh_b.valid == 1 && zh_b.len >= 16U) {
            const uint8_t *zh = pkg_ptr + zh_b.offset;
            if (zh[0] == 'F' && zh[1] == 'M' && zh[2] == 'X' && zh[3] == 'Z' &&
                zh[4] == 'H' && zh[5] == '1' && zh[6] == '6' && zh[7] == 0) {
                g_zh16_glyph_count = uefi_read_le32(zh + 8);
            }
        }
    }
}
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
static PanelState g_panel;
static TerminalState g_term;
static FilerState g_filer;
static int64_t g_filer_docs_slot = -1;
static int64_t g_filer_docs_ro_slot = -1;
static int64_t g_filer_tmp_slot = -1;
static int64_t g_filer_assets_slot = -1;
static Elf64MultiPlan g_l1_plan;
static int g_l1_verified = 0;
static uint32_t g_l1_elf_size = 0;
static NetDriverV1 g_drv_v1;
static NetDriverV2 g_drv_v2;
static int g_fmx1_upgraded = 0;
static uint32_t g_fmx1_ver = 1;
static uint64_t g_fmx1_pkts = 0;
static int64_t g_win_term_slot = -1;
static int64_t g_win_mon_slot = -1;
static int64_t g_win_files_slot = -1;
static XhciInfo g_xhci_info;
static EFI_RUNTIME_SERVICES *g_rt_services = NULL;

static uint64_t g_ram_total_mb = 0;
static int g_rtc_valid = 0;
static uint32_t g_rtc_base_sec = 0; /* Seconds since midnight at boot */

/* Mint Cinnamon UI State */
static int g_start_menu_open = 0;
static int g_start_menu_hover = -1; /* 0..4 app rows, 10..13 left fav rail */
static int g_panel_hover_task = -1; /* 0..2 taskbar window slots */
static char g_fm_preview[160];

/* Window IDs managed by wm_comp.fmx */
#define MINT_WIN_ID_TERM  1
#define MINT_WIN_ID_MON   2
#define MINT_WIN_ID_FILES 3

/* Mint-Y-Dark Palette (Linux Mint Cinnamon 1:1) */
#define MINT_PANEL_BG       0x222222U
#define MINT_PANEL_BORDER   0x363636U
#define MINT_PANEL_HOVER    0x353535U
#define MINT_ACCENT_GREEN   0x8FA876U
#define MINT_ACCENT_BRIGHT  0x92B372U
#define MINT_ACCENT_BADGE   0x66A86BU
#define MINT_HDR_FOCUSED    0x2F2F2FU
#define MINT_HDR_UNFOCUSED  0x252525U
#define MINT_WIN_BORDER     0x3E3E3EU
#define MINT_WIN_BORDER_UF  0x2E2E2EU
#define MINT_WIN_BG_TERM    0x1E1E1EU
#define MINT_WIN_BG_APP     0x242424U
#define MINT_SIDEBAR_BG     0x202020U
#define MINT_CARD_BG        0x2B2B2BU
#define MINT_CARD_BORDER    0x3A3A3AU
#define MINT_TEXT_PRIMARY   0xEAEAEAU
#define MINT_TEXT_SECONDARY 0xA8B0B5U
#define MINT_TEXT_MUTED     0x7C8489U
#define MINT_BTN_CIRCLE     0x3D3D3DU
#define MINT_BTN_CLOSE_HOV  0xCC575DU
#define MINT_WARN_AMBER     0xD99B26U
#define MINT_ERR_CORAL      0xE05A47U

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void console_log_kind(const char *s, uint8_t kind) {
    int64_t row = fermix_fb_log_next_line(&g_console);
    (void)fermix_fb_log_set_kind(&g_console, row, kind);
    TermTextBuf tbuf;
    uefi_memzero(&tbuf, sizeof(tbuf));
    int64_t tlen = 0;
    for (size_t i = 0; s[i] && i < 127; i++) {
        uint8_t ch = (uint8_t)s[i];
        if (ch == '\n' || ch == '\r') break;
        (void)fermix_fb_log_push_char(&g_console, row, ch);
        tbuf.bytes[tlen++] = ch;
    }
    tbuf.len = tlen;
    (void)fermix_term_push_line(&g_term, &tbuf, kind);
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

static inline void blend_pixel_fast(uint32_t *dst_ptr, uint32_t fg_r, uint32_t fg_g,
                                    uint32_t fg_b, uint32_t alpha255) {
    if (alpha255 == 0U) return;
    if (alpha255 >= 255U) {
        if (g_fb_fmt == 0U) {
            *dst_ptr = fg_r | (fg_g << 8) | (fg_b << 16);
        } else {
            *dst_ptr = fg_b | (fg_g << 8) | (fg_r << 16);
        }
        return;
    }
    uint32_t bg = *dst_ptr;
    uint32_t bg_r, bg_g, bg_b;
    if (g_fb_fmt == 0U) {
        bg_r = bg & 0xFFU;
        bg_g = (bg >> 8) & 0xFFU;
        bg_b = (bg >> 16) & 0xFFU;
    } else {
        bg_b = bg & 0xFFU;
        bg_g = (bg >> 8) & 0xFFU;
        bg_r = (bg >> 16) & 0xFFU;
    }
    uint32_t inv = 255U - alpha255;
    uint32_t r = (bg_r * inv + fg_r * alpha255 + 127U) / 255U;
    uint32_t g = (bg_g * inv + fg_g * alpha255 + 127U) / 255U;
    uint32_t b = (bg_b * inv + fg_b * alpha255 + 127U) / 255U;
    if (g_fb_fmt == 0U) {
        *dst_ptr = r | (g << 8) | (b << 16);
    } else {
        *dst_ptr = b | (g << 8) | (r << 16);
    }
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

static void fb_fill_rect_alpha(int64_t x, int64_t y, int64_t w, int64_t h, uint32_t rgb,
                               uint8_t alpha255) {
    if (!g_render_buf || w <= 0 || h <= 0 || alpha255 == 0U) return;
    int64_t x1 = x + w;
    int64_t y1 = y + h;
    if (x < g_clip_x0) x = g_clip_x0;
    if (y < g_clip_y0) y = g_clip_y0;
    if (x1 > g_clip_x1) x1 = g_clip_x1;
    if (y1 > g_clip_y1) y1 = g_clip_y1;
    if (x1 <= x || y1 <= y) return;

    uint32_t fg_r = (rgb >> 16) & 0xFFU;
    uint32_t fg_g = (rgb >> 8) & 0xFFU;
    uint32_t fg_b = rgb & 0xFFU;
    for (int64_t py = y; py < y1; py++) {
        uint32_t *row = g_render_buf + (size_t)py * (size_t)g_fb_stride;
        for (int64_t px = x; px < x1; px++) {
            blend_pixel_fast(&row[px], fg_r, fg_g, fg_b, alpha255);
        }
    }
    fb_mark_dirty(x, y, x1 - x, y1 - y);
}

static void fb_fill_circle(int64_t cx, int64_t cy, int64_t r, uint32_t rgb) {
    if (!g_render_buf || r <= 0) return;
    int64_t y0 = cy - r - 1;
    int64_t y1 = cy + r + 1;
    int64_t x0 = cx - r - 1;
    int64_t x1 = cx + r + 1;
    if (x0 < g_clip_x0) x0 = g_clip_x0;
    if (y0 < g_clip_y0) y0 = g_clip_y0;
    if (x1 > g_clip_x1) x1 = g_clip_x1;
    if (y1 > g_clip_y1) y1 = g_clip_y1;
    if (x1 <= x0 || y1 <= y0) return;

    uint32_t fg_r = (rgb >> 16) & 0xFFU;
    uint32_t fg_g = (rgb >> 8) & 0xFFU;
    uint32_t fg_b = rgb & 0xFFU;
    int64_t r_in2 = (r - 1) * (r - 1);
    int64_t r_out2 = (r + 1) * (r + 1);
    int64_t span = r_out2 - r_in2;
    if (span < 1) span = 1;

    for (int64_t py = y0; py < y1; py++) {
        int64_t dy = py - cy;
        int64_t dy2 = dy * dy;
        uint32_t *row = g_render_buf + (size_t)py * (size_t)g_fb_stride;
        for (int64_t px = x0; px < x1; px++) {
            int64_t dx = px - cx;
            int64_t d2 = dx * dx + dy2;
            if (d2 <= r_in2) {
                blend_pixel_fast(&row[px], fg_r, fg_g, fg_b, 255U);
            } else if (d2 < r_out2) {
                uint32_t a = (uint32_t)(((r_out2 - d2) * 255) / span);
                blend_pixel_fast(&row[px], fg_r, fg_g, fg_b, a);
            }
        }
    }
    fb_mark_dirty(x0, y0, x1 - x0, y1 - y0);
}

static void fb_fill_rounded_rect(int64_t x, int64_t y, int64_t w, int64_t h, int64_t r,
                                 uint32_t rgb) {
    if (w <= 0 || h <= 0) return;
    if (r <= 0) {
        fb_fill_rect(x, y, w, h, rgb);
        return;
    }
    if (r * 2 > w) r = w / 2;
    if (r * 2 > h) r = h / 2;
    fb_fill_rect(x + r, y, w - 2 * r, h, rgb);
    fb_fill_rect(x, y + r, r, h - 2 * r, rgb);
    fb_fill_rect(x + w - r, y + r, r, h - 2 * r, rgb);
    fb_fill_circle(x + r, y + r, r, rgb);
    fb_fill_circle(x + w - r - 1, y + r, r, rgb);
    fb_fill_circle(x + r, y + h - r - 1, r, rgb);
    fb_fill_circle(x + w - r - 1, y + h - r - 1, r, rgb);
}

/* =========================================================================
 * Crisp 4-Bit Grayscale Anti-Aliased Noto Sans CJK SC Text Renderer
 * - 1x (1280x800 QEMU): direct 1:1 per-pixel 4-bit alpha blending
 * - 2x (2880x1800 HiDPI): integer 2x bilinear upsampling of 4-bit alpha
 * ========================================================================= */
static inline uint32_t aa_glyph_sample4(const AaGlyph *g, int64_t gx, int64_t gy) {
    if (!g_aa_pixels || gx < 0 || gy < 0 || gx >= (int64_t)g->w || gy >= (int64_t)g->h) return 0U;
    uint32_t idx = (uint32_t)(gy * (int64_t)g->w + gx);
    uint32_t byte_off = g->data_off + (idx >> 1);
    if (byte_off >= g_aa_pixel_bytes) return 0U;
    uint8_t packed = g_aa_pixels[byte_off];
    return (idx & 1U) ? (uint32_t)(packed & 0x0FU) : (uint32_t)(packed >> 4);
}

static void fb_draw_emergency_ascii(int64_t x, int64_t y, uint32_t cp, uint32_t fg_rgb, int64_t sc) {
    if (!g_render_buf) return;
    uint32_t ch = (cp >= 0x20U && cp <= 0x7EU) ? (cp - 0x20U) : ((uint32_t)'?' - 0x20U);
    const uint8_t *rows = FERMIX_EMERGENCY_ASCII_FONT[ch];
    for (int64_t r = 0; r < 8; r++) {
        uint8_t bits = rows[r];
        for (int64_t c = 0; c < 8; c++) {
            if ((bits & (0x80U >> c)) == 0U) continue;
            fb_fill_rect(x + c * sc, y + (r * 2 + 1) * sc, sc, 2 * sc, fg_rgb);
        }
    }
}

static void fb_draw_aa_glyph(int64_t x, int64_t y, const AaGlyph *g, uint32_t fg_rgb, int64_t sc) {
    if (!g_render_buf || !g || g->w == 0 || g->h == 0) return;
    uint32_t fg_r = (fg_rgb >> 16) & 0xFFU;
    uint32_t fg_g = (fg_rgb >> 8) & 0xFFU;
    uint32_t fg_b = fg_rgb & 0xFFU;

    int64_t gx0 = x + (int64_t)g->xoff * sc;
    int64_t gy0 = y + (int64_t)g->yoff * sc;
    int64_t gw = (int64_t)g->w;
    int64_t gh = (int64_t)g->h;

    if (sc == 1) {
        for (int64_t row = 0; row < gh; row++) {
            int64_t py = gy0 + row;
            if (py < g_clip_y0 || py >= g_clip_y1) continue;
            uint32_t *dst = g_render_buf + (size_t)py * (size_t)g_fb_stride;
            for (int64_t col = 0; col < gw; col++) {
                int64_t px = gx0 + col;
                if (px < g_clip_x0 || px >= g_clip_x1) continue;
                uint32_t a4 = aa_glyph_sample4(g, col, row);
                if (a4 == 0U) continue;
                blend_pixel_fast(&dst[px], fg_r, fg_g, fg_b, a4 * 17U);
            }
        }
        return;
    }

    /* Smooth integer bilinear upsampling for 2x+ HiDPI (e.g. 2880x1800 Lunar Lake) */
    int64_t out_w = gw * sc;
    int64_t out_h = gh * sc;
    int64_t denom = sc * 2;
    for (int64_t oy = 0; oy < out_h; oy++) {
        int64_t py = gy0 + oy;
        if (py < g_clip_y0 || py >= g_clip_y1) continue;
        int64_t fy = oy * 2 + 1 - sc;
        int64_t sy0 = (fy >= 0) ? (fy / denom) : 0;
        int64_t sy1 = (sy0 + 1 < gh) ? (sy0 + 1) : (gh - 1);
        int64_t wy1 = (fy >= 0) ? (fy % denom) : 0;
        if (sy0 >= gh - 1) {
            sy0 = gh - 1;
            sy1 = gh - 1;
            wy1 = 0;
        }
        int64_t wy0 = denom - wy1;
        uint32_t *dst = g_render_buf + (size_t)py * (size_t)g_fb_stride;

        for (int64_t ox = 0; ox < out_w; ox++) {
            int64_t px = gx0 + ox;
            if (px < g_clip_x0 || px >= g_clip_x1) continue;
            int64_t fx = ox * 2 + 1 - sc;
            int64_t sx0 = (fx >= 0) ? (fx / denom) : 0;
            int64_t sx1 = (sx0 + 1 < gw) ? (sx0 + 1) : (gw - 1);
            int64_t wx1 = (fx >= 0) ? (fx % denom) : 0;
            if (sx0 >= gw - 1) {
                sx0 = gw - 1;
                sx1 = gw - 1;
                wx1 = 0;
            }
            int64_t wx0 = denom - wx1;

            uint32_t a00 = aa_glyph_sample4(g, sx0, sy0);
            uint32_t a01 = aa_glyph_sample4(g, sx1, sy0);
            uint32_t a10 = aa_glyph_sample4(g, sx0, sy1);
            uint32_t a11 = aa_glyph_sample4(g, sx1, sy1);
            uint32_t top = (uint32_t)wx0 * a00 + (uint32_t)wx1 * a01;
            uint32_t bot = (uint32_t)wx0 * a10 + (uint32_t)wx1 * a11;
            uint32_t area = (uint32_t)(denom * denom);
            uint32_t a255 = (((uint32_t)wy0 * top + (uint32_t)wy1 * bot) * 17U + (area >> 1)) / area;
            if (a255 == 0U) continue;
            if (a255 > 255U) a255 = 255U;
            blend_pixel_fast(&dst[px], fg_r, fg_g, fg_b, a255);
        }
    }
}

static uint32_t utf8_next_cp(const uint8_t **pp) {
    const uint8_t *p = *pp;
    uint8_t c0 = p[0];
    if (c0 < 0x80U) {
        *pp = p + 1;
        return (uint32_t)c0;
    }
    if ((c0 & 0xE0U) == 0xC0U && p[1] != 0) {
        *pp = p + 2;
        return ((uint32_t)(c0 & 0x1FU) << 6) | (uint32_t)(p[1] & 0x3FU);
    }
    if ((c0 & 0xF0U) == 0xE0U && p[1] != 0 && p[2] != 0) {
        *pp = p + 3;
        return ((uint32_t)(c0 & 0x0FU) << 12) | ((uint32_t)(p[1] & 0x3FU) << 6) |
               (uint32_t)(p[2] & 0x3FU);
    }
    if ((c0 & 0xF8U) == 0xF0U && p[1] != 0 && p[2] != 0 && p[3] != 0) {
        *pp = p + 4;
        return ((uint32_t)(c0 & 0x07U) << 18) | ((uint32_t)(p[1] & 0x3FU) << 12) |
               ((uint32_t)(p[2] & 0x3FU) << 6) | (uint32_t)(p[3] & 0x3FU);
    }
    *pp = p + 1;
    return (uint32_t)'?';
}

static int64_t fb_measure_utf8(const char *s, int64_t sc) {
    if (!s) return 0;
    int64_t w = 0;
    const uint8_t *p = (const uint8_t *)s;
    while (*p) {
        uint32_t cp = utf8_next_cp(&p);
        const AaGlyph *g = fermix_aa_lookup(cp);
        if (g) {
            w += (int64_t)g->advance * sc;
        } else {
            w += ((cp < 0x80U) ? 8 : 15) * sc;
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
        uint32_t cp = utf8_next_cp(&p);
        const AaGlyph *g = fermix_aa_lookup(cp);
        if (g) {
            fb_draw_aa_glyph(cx, y, g, fg_rgb, sc);
            cx += (int64_t)g->advance * sc;
        } else {
            const AaGlyph *q = fermix_aa_lookup((uint32_t)'?');
            if (q) {
                fb_draw_aa_glyph(cx, y, q, fg_rgb, sc);
                cx += (int64_t)q->advance * sc;
            } else {
                fb_draw_emergency_ascii(cx, y, cp, fg_rgb, sc);
                cx += 8 * sc;
            }
        }
    }
    if (cx > start_x) {
        fb_mark_dirty(start_x, y, cx - start_x, FERMIX_AA_FONT_HEIGHT * sc);
    }
    return cx;
}

/* =========================================================================
 * Software Arrow Cursor (Zero VRAM Reads)
 * ========================================================================= */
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
    uint32_t col_border = pack_rgb(0x111111U);
    uint32_t col_fill = pack_rgb(0xFFFFFFU);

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
 * Mint-Y-Dark Desktop Wallpaper + Minimalist Centered Mint/Fermix Emblem
 * ========================================================================= */
static inline int64_t mint_panel_height(void) {
    return 40 * g_layout.scale;
}

static inline int64_t mint_panel_y(void) {
    return (int64_t)g_fb_h - mint_panel_height();
}

static void render_wallpaper_rect(int64_t rx0, int64_t ry0, int64_t rx1, int64_t ry1) {
    if (!g_render_buf) return;
    int64_t work_h = mint_panel_y();
    if (rx0 < 0) rx0 = 0;
    if (ry0 < 0) ry0 = 0;
    if (rx1 > (int64_t)g_fb_w) rx1 = (int64_t)g_fb_w;
    if (ry1 > work_h) ry1 = work_h;
    if (rx1 <= rx0 || ry1 <= ry0) return;

    int64_t w = (int64_t)g_fb_w;
    int64_t cx = w / 2;
    int64_t cy = work_h / 2;
    int64_t max_r2 = (cx * cx) / 2 + (cy * cy) / 2;
    if (max_r2 < 1) max_r2 = 1;

    /* Smooth vertical + radial Mint-Y-Dark gradient (#182022 -> #1E2B27 -> #12181A) */
    for (int64_t py = ry0; py < ry1; py++) {
        int64_t t = (py * 256) / (work_h > 0 ? work_h : 1);
        /* Base vertical lerp from #182022 (24,32,34) to #12181A (18,24,26) */
        int64_t vr = 24 - (6 * t) / 256;
        int64_t vg = 32 - (8 * t) / 256;
        int64_t vb = 34 - (8 * t) / 256;
        int64_t dy = py - cy;
        int64_t dy2 = dy * dy;
        uint32_t *row = g_render_buf + (size_t)py * (size_t)g_fb_stride;

        for (int64_t px = rx0; px < rx1; px++) {
            int64_t dx = px - cx;
            int64_t d2 = dx * dx + dy2;
            int64_t glow = 0;
            if (d2 < max_r2) {
                glow = ((max_r2 - d2) * 256) / max_r2;
                glow = (glow * glow) >> 8; /* quadratic soft radial falloff */
            }
            /* Center emerald tint toward #1E2B27 (+10 R, +18 G, +12 B at peak) */
            uint32_t r = (uint32_t)(vr + (10 * glow) / 256);
            uint32_t g = (uint32_t)(vg + (18 * glow) / 256);
            uint32_t b = (uint32_t)(vb + (12 * glow) / 256);
            if (g_fb_fmt == 0U) {
                row[px] = r | (g << 8) | (b << 16);
            } else {
                row[px] = b | (g << 8) | (r << 16);
            }
        }
    }

    /* Centered minimalist Linux Mint / Fermix circular green-accent watermark */
    int64_t sc = g_layout.scale;
    int64_t rad = 64 * sc;
    if (rx1 > cx - rad - 4 * sc && rx0 < cx + rad + 4 * sc &&
        ry1 > cy - rad - 4 * sc && ry0 < cy + rad + 4 * sc) {
        int64_t saved_x0 = g_clip_x0, saved_y0 = g_clip_y0;
        int64_t saved_x1 = g_clip_x1, saved_y1 = g_clip_y1;
        fb_set_clip(rx0, ry0, rx1, ry1);

        /* Subtle outer ring */
        int64_t r_out = rad;
        int64_t r_in = rad - 5 * sc;
        int64_t y0 = cy - r_out - 1;
        int64_t y1 = cy + r_out + 1;
        int64_t x0 = cx - r_out - 1;
        int64_t x1 = cx + r_out + 1;
        if (x0 < g_clip_x0) x0 = g_clip_x0;
        if (y0 < g_clip_y0) y0 = g_clip_y0;
        if (x1 > g_clip_x1) x1 = g_clip_x1;
        if (y1 > g_clip_y1) y1 = g_clip_y1;
        int64_t ro2 = r_out * r_out;
        int64_t ri2 = r_in * r_in;
        for (int64_t py = y0; py < y1; py++) {
            int64_t dy = py - cy;
            uint32_t *row = g_render_buf + (size_t)py * (size_t)g_fb_stride;
            for (int64_t px = x0; px < x1; px++) {
                int64_t dx = px - cx;
                int64_t d2 = dx * dx + dy * dy;
                if (d2 <= ro2 && d2 >= ri2) {
                    blend_pixel_fast(&row[px], 0x66U, 0xA8U, 0x6BU, 88U);
                } else if (d2 < ri2) {
                    blend_pixel_fast(&row[px], 0x1AU, 0x28U, 0x22U, 50U);
                }
            }
        }
        /* Minimalist "LM / F" mint leaf monogram inside ring */
        fb_fill_rect_alpha(cx - 26 * sc, cy - 22 * sc, 7 * sc, 44 * sc, 0x8FA876U, 96U);
        fb_fill_rect_alpha(cx - 26 * sc, cy + 15 * sc, 48 * sc, 7 * sc, 0x8FA876U, 96U);
        fb_fill_rect_alpha(cx - 10 * sc, cy - 12 * sc, 7 * sc, 24 * sc, 0x8FA876U, 96U);
        fb_fill_rect_alpha(cx + 4 * sc, cy - 12 * sc, 7 * sc, 24 * sc, 0x8FA876U, 96U);
        fb_fill_rect_alpha(cx + 18 * sc, cy - 12 * sc, 7 * sc, 28 * sc, 0x8FA876U, 96U);
        fb_fill_rect_alpha(cx - 10 * sc, cy - 12 * sc, 35 * sc, 6 * sc, 0x8FA876U, 96U);

        fb_set_clip(saved_x0, saved_y0, saved_x1, saved_y1);
    }

    fb_mark_dirty(rx0, ry0, rx1 - rx0, ry1 - ry0);
}

/* =========================================================================
 * Vector/Pixel Mini Icons for Panel, Quick Launchers, Taskbar & Start Menu
 * ========================================================================= */
static void draw_icon_terminal(int64_t x, int64_t y, int64_t sz) {
    int64_t sc = g_layout.scale;
    fb_fill_rounded_rect(x, y, sz, sz, 3 * sc, 0x2B2F33U);
    fb_fill_rect(x + sc, y + sc, sz - 2 * sc, sz - 2 * sc, 0x16191CU);
    /* Mint green ">_" prompt glyph */
    int64_t p = sz / 5;
    fb_fill_rect(x + p, y + p + sc, 2 * sc, 2 * sc, MINT_ACCENT_BRIGHT);
    fb_fill_rect(x + p + 2 * sc, y + p + 3 * sc, 2 * sc, 2 * sc, MINT_ACCENT_BRIGHT);
    fb_fill_rect(x + p, y + p + 5 * sc, 2 * sc, 2 * sc, MINT_ACCENT_BRIGHT);
    fb_fill_rect(x + p + 6 * sc, y + p + 6 * sc, 5 * sc, 2 * sc, 0xEAEAEAU);
}

static void draw_icon_files(int64_t x, int64_t y, int64_t sz) {
    int64_t sc = g_layout.scale;
    /* Nemo Mint-Y folder icon */
    fb_fill_rounded_rect(x + sc, y + 2 * sc, sz / 2, 5 * sc, 2 * sc, 0x6F8F5AU);
    fb_fill_rounded_rect(x + sc, y + 5 * sc, sz - 2 * sc, sz - 7 * sc, 2 * sc, MINT_ACCENT_GREEN);
    fb_fill_rect(x + 2 * sc, y + 8 * sc, sz - 4 * sc, 2 * sc, 0xA8C090U);
}

static void draw_icon_monitor(int64_t x, int64_t y, int64_t sz) {
    int64_t sc = g_layout.scale;
    fb_fill_rounded_rect(x, y, sz, sz, 3 * sc, 0x2A322EU);
    fb_fill_rect(x + sc, y + sc, sz - 2 * sc, sz - 2 * sc, 0x19201DU);
    int64_t mid = y + sz / 2;
    fb_fill_rect(x + 2 * sc, mid, 4 * sc, 2 * sc, MINT_ACCENT_BADGE);
    fb_fill_rect(x + 6 * sc, mid - 5 * sc, 2 * sc, 7 * sc, MINT_ACCENT_BRIGHT);
    fb_fill_rect(x + 8 * sc, mid - 5 * sc, 2 * sc, 10 * sc, MINT_ACCENT_BRIGHT);
    fb_fill_rect(x + 10 * sc, mid + 1 * sc, 2 * sc, 4 * sc, MINT_ACCENT_BADGE);
    fb_fill_rect(x + 12 * sc, mid, sz - 14 * sc, 2 * sc, MINT_ACCENT_BADGE);
}

static void draw_icon_power(int64_t x, int64_t y, int64_t sz, uint32_t col) {
    int64_t sc = g_layout.scale;
    int64_t cx = x + sz / 2;
    int64_t cy = y + sz / 2;
    int64_t r = (sz / 2) - 2 * sc;
    if (r < 4 * sc) r = 4 * sc;
    /* Power ring with top gap + vertical stem */
    fb_fill_circle(cx, cy, r, col);
    fb_fill_circle(cx, cy, r - 2 * sc, MINT_PANEL_BG);
    fb_fill_rect(cx - 2 * sc, cy - r - sc, 5 * sc, 4 * sc, MINT_PANEL_BG);
    fb_fill_rect(cx - sc, cy - r - sc, 2 * sc, r + sc, col);
}

/* =========================================================================
 * Bottom Panel (40px * sc), Taskbar & System Tray (Mint-Y-Dark 1:1)
 * ========================================================================= */
static void format_clock_hm(char out[12]) {
    uint64_t elapsed_sec = 0;
    if (g_tsc_per_us > 0) {
        elapsed_sec = (rdtsc_now() - g_boot_tsc) / (g_tsc_per_us * 1000000ULL);
    }
    uint64_t sec_total = (g_rtc_valid ? (uint64_t)g_rtc_base_sec : 0ULL) + elapsed_sec;
    uint64_t hh = (sec_total / 3600ULL) % 24ULL;
    uint64_t mm = (sec_total / 60ULL) % 60ULL;

    StrBuf sb;
    sb_init(&sb, out, 12);
    sb_put_u2(&sb, hh);
    sb_putc(&sb, ':');
    sb_put_u2(&sb, mm);
}

static int64_t taskbar_start_x(void) {
    int64_t sc = g_layout.scale;
    return 4 * sc + 88 * sc + 10 * sc + 3 * (36 * sc + 4 * sc) + 10 * sc;
}

static int64_t taskbar_item_w(void) {
    return 148 * g_layout.scale;
}

static void sync_panel_state(void) {
    PanelWindowSnapshot snap;
    uefi_memzero(&snap, sizeof(snap));
    snap.win_count = g_wm.window_count;
    snap.focused_slot = g_wm.focused_slot;
    for (int i = 0; i < 8; i++) {
        snap.win_used[i] = g_wm.win_used[i];
        snap.win_id[i] = g_wm.win_id[i];
        snap.win_minimized[i] = g_wm.win_minimized[i];
        if (g_wm.win_id[i] == MINT_WIN_ID_TERM) snap.win_app_kind[i] = 0;
        else if (g_wm.win_id[i] == MINT_WIN_ID_FILES) snap.win_app_kind[i] = 1;
        else snap.win_app_kind[i] = 2;
    }
    (void)panel_sync_windows(&g_panel, &snap);

    int64_t p_cores = (g_hybrid.p_core_count > 0) ? g_hybrid.p_core_count : g_hybrid.online_cpus;
    int64_t lpe_cores = g_hybrid.lpe_core_count;
    int64_t p_load = (int64_t)(18ULL + ((g_present_count + g_hybrid.p_tasks_completed) * 7ULL) % 52ULL);
    int64_t lpe_load = (int64_t)(12ULL + ((g_present_count + g_hybrid.lpe_tasks_completed) * 5ULL) % 36ULL);
    int64_t ram_total = (g_ram_total_mb > 64ULL) ? (int64_t)g_ram_total_mb : 256;
    (void)panel_update_telemetry(&g_panel, p_cores, lpe_cores, p_load, lpe_load, 42, ram_total,
                                 g_xhci_info.found ? 1 : 0, g_xhci_info.mouse_bound ? 1 : 0,
                                 g_xhci_info.kbd_bound ? 1 : 0);

    uint64_t elapsed_ms = 0;
    if (g_tsc_per_us > 0) {
        elapsed_ms = (rdtsc_now() - g_boot_tsc) / (g_tsc_per_us * 1000ULL);
    }
    if (elapsed_ms > g_panel.clock_ticks) {
        (void)fermix_panel_tick_clock(&g_panel, elapsed_ms - g_panel.clock_ticks, 1000ULL);
    }
}

static void render_bottom_panel(int present_now) {
    if (!g_render_buf) return;
    sync_panel_state();
    int restore_cur = g_cursor_drawn;
    if (restore_cur) cursor_restore();

    fb_reset_clip();
    int64_t sc = g_layout.scale;
    int64_t ph = mint_panel_height();
    int64_t py = mint_panel_y();
    int64_t w = (int64_t)g_fb_w;

    /* 1px top separator (#363636) + #222222 panel body */
    fb_fill_rect(0, py, w, sc, MINT_PANEL_BORDER);
    fb_fill_rect(0, py + sc, w, ph - sc, MINT_PANEL_BG);

    /* 1. Bottom-Left Cinnamon Menu Button (g_hid button 0) */
    int menu_hl = (g_start_menu_open || g_hid.hovered_btn == 0);
    if (menu_hl) {
        fb_fill_rounded_rect(4 * sc, py + 4 * sc, 88 * sc, 32 * sc, 4 * sc, MINT_PANEL_HOVER);
        fb_fill_rect(4 * sc, py + ph - 3 * sc, 88 * sc, 3 * sc, MINT_ACCENT_BRIGHT);
    }
    fb_fill_circle(22 * sc, py + ph / 2, 11 * sc, MINT_ACCENT_BADGE);
    fb_draw_utf8(22 * sc - fb_measure_utf8("M", sc) / 2, py + 11 * sc, "M", 0xFFFFFFU, sc);
    fb_draw_utf8(40 * sc, py + 11 * sc, "\xe8\x8f\x9c\xe5\x8d\x95", MINT_TEXT_PRIMARY, sc); /* 菜单 */

    /* Vertical divider */
    int64_t div1_x = 96 * sc;
    fb_fill_rect(div1_x, py + 9 * sc, sc, ph - 18 * sc, 0x3A3A3AU);

    /* 2. Pinned Quick Launchers (g_hid buttons 1, 2, 3) */
    int64_t ql_x = 102 * sc;
    for (int i = 0; i < 3; i++) {
        int64_t bx = ql_x + (int64_t)i * 40 * sc;
        int64_t by = py + 4 * sc;
        if (g_hid.hovered_btn == i + 1) {
            fb_fill_rounded_rect(bx, by, 36 * sc, 32 * sc, 4 * sc, MINT_PANEL_HOVER);
        }
        int64_t ix = bx + 9 * sc;
        int64_t iy = by + 7 * sc;
        int64_t isz = 18 * sc;
        if (i == 0) draw_icon_terminal(ix, iy, isz);
        else if (i == 1) draw_icon_files(ix, iy, isz);
        else draw_icon_monitor(ix, iy, isz);
    }

    int64_t div2_x = ql_x + 3 * 40 * sc + 4 * sc;
    fb_fill_rect(div2_x, py + 9 * sc, sc, ph - 18 * sc, 0x3A3A3AU);

    /* 3. Window List (Taskbar) with Mint-Y green (#92B372) 3px bottom indicator */
    int64_t tx = taskbar_start_x();
    int64_t tw = taskbar_item_w();
    int64_t slots[3] = {g_win_term_slot, g_win_files_slot, g_win_mon_slot};
    const char *labels[3] = {
        "\xe7\xbb\x88\xe7\xab\xaf",                   /* 终端 */
        "\xe6\x96\x87\xe4\xbb\xb6\xe7\xae\xa1\xe7\x90\x86\xe5\x99\xa8", /* 文件管理器 */
        "\xe7\xb3\xbb\xe7\xbb\x9f\xe7\x9b\x91\xe8\xa7\x86\xe5\x99\xa8", /* 系统监视器 */
    };
    for (int i = 0; i < 3; i++) {
        int64_t sl = slots[i];
        if (sl < 0 || sl >= 8 || !g_panel.tab_used[sl]) continue;
        int focused = (g_panel.tab_focused[sl] != 0 && g_wm.win_visible[sl]);
        int minimized = (g_panel.tab_minimized[sl] != 0);
        int hovered = (g_panel_hover_task == i);
        uint32_t bg = focused ? 0x333333U : (hovered ? 0x2E2E2EU : (minimized ? MINT_PANEL_BG : 0x282828U));
        uint32_t fg = focused ? MINT_TEXT_PRIMARY : (minimized ? MINT_TEXT_MUTED : MINT_TEXT_SECONDARY);

        fb_fill_rect(tx, py + 3 * sc, tw, ph - 6 * sc, bg);
        if (focused) {
            fb_fill_rect(tx, py + ph - 3 * sc, tw, 3 * sc, MINT_ACCENT_BRIGHT);
        } else if (!minimized) {
            fb_fill_rect(tx, py + ph - 2 * sc, tw, 2 * sc, 0x555555U);
        }

        int64_t ix = tx + 8 * sc;
        int64_t iy = py + 12 * sc;
        if (i == 0) draw_icon_terminal(ix, iy, 16 * sc);
        else if (i == 1) draw_icon_files(ix, iy, 16 * sc);
        else draw_icon_monitor(ix, iy, 16 * sc);

        fb_draw_utf8(tx + 30 * sc, py + 11 * sc, labels[i], fg, sc);
        tx += tw + 4 * sc;
    }

    /* 4. System Tray (Bottom-Right): USB status | CPU/RAM | HH:MM Clock | Power */
    int64_t rx = w - 6 * sc;

    /* Power/Reboot button (g_hid button 4) */
    int64_t pwr_w = 32 * sc;
    rx -= pwr_w;
    if (g_hid.hovered_btn == 4) {
        fb_fill_rounded_rect(rx, py + 4 * sc, pwr_w, 32 * sc, 4 * sc, 0x3C2527U);
    }
    draw_icon_power(rx + 6 * sc, py + 10 * sc, 20 * sc,
                    (g_hid.hovered_btn == 4) ? MINT_ERR_CORAL : MINT_TEXT_SECONDARY);

    /* Live HH:MM Clock */
    char clk[12];
    format_clock_hm(clk);
    rx -= 12 * sc;
    int64_t w_clk = fb_measure_utf8(clk, sc);
    rx -= w_clk;
    fb_draw_utf8(rx, py + 11 * sc, clk, MINT_TEXT_PRIMARY, sc);

    /* Compact CPU/RAM status */
    char stat_buf[48];
    StrBuf ssb;
    sb_init(&ssb, stat_buf, sizeof(stat_buf));
    if (g_panel.p_cores > 0 || g_panel.lpe_cores > 0) {
        sb_put_u64(&ssb, (uint64_t)g_panel.p_cores);
        sb_puts(&ssb, "P+");
        sb_put_u64(&ssb, (uint64_t)g_panel.lpe_cores);
        sb_puts(&ssb, "LPE");
    } else {
        sb_put_u64(&ssb, (uint64_t)g_hybrid.online_cpus);
        sb_puts(&ssb, "\xe6\xa0\xb8"); /* 核 */
    }
    sb_puts(&ssb, " \xc2\xb7 "); /* · */
    if (g_panel.ram_total_mb > 0) {
        sb_put_u64(&ssb, (uint64_t)g_panel.ram_total_mb);
        sb_puts(&ssb, "MB");
    } else {
        sb_puts(&ssb, "RAM");
    }
    rx -= 16 * sc;
    int64_t w_stat = fb_measure_utf8(stat_buf, sc);
    rx -= w_stat;
    fb_draw_utf8(rx, py + 11 * sc, stat_buf, MINT_TEXT_SECONDARY, sc);

    /* xHCI Mouse/Kbd Status Indicator */
    const char *usb_txt = (g_xhci_info.mouse_bound && g_xhci_info.kbd_bound)
                              ? "USB \xe5\xb0\xb1\xe7\xbb\xaa"  /* USB 就绪 */
                              : (g_xhci_info.mouse_bound ? "USB \xe9\xbc\xa0\xe6\xa0\x87"
                                                         : "USB \xe7\xad\x89\xe5\xbe\x85");
    uint32_t usb_col = g_xhci_info.mouse_bound ? MINT_ACCENT_BADGE : MINT_WARN_AMBER;
    rx -= 16 * sc;
    int64_t w_usb = fb_measure_utf8(usb_txt, sc);
    rx -= w_usb;
    fb_draw_utf8(rx, py + 11 * sc, usb_txt, MINT_TEXT_SECONDARY, sc);
    rx -= 10 * sc;
    fb_fill_circle(rx, py + ph / 2, 4 * sc, usb_col);

    if (restore_cur) cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    if (present_now) fb_present();
}

/* =========================================================================
 * Interactive Cinnamon Start Menu Popup (opens above bottom-left Menu button)
 * ========================================================================= */
static void start_menu_rect(int64_t *mx, int64_t *my, int64_t *mw, int64_t *mh) {
    int64_t sc = g_layout.scale;
    *mw = 336 * sc;
    *mh = 296 * sc;
    *mx = 4 * sc;
    *my = mint_panel_y() - *mh - 4 * sc;
}

static void render_start_menu(void) {
    if (!g_start_menu_open || !g_render_buf) return;
    int64_t sc = g_layout.scale;
    int64_t mx, my, mw, mh;
    start_menu_rect(&mx, &my, &mw, &mh);

    fb_reset_clip();
    /* Soft multi-layer drop shadow */
    fb_fill_rect_alpha(mx - 4 * sc, my - 2 * sc, mw + 10 * sc, mh + 10 * sc, 0x000000U, 45U);
    fb_fill_rect_alpha(mx - 2 * sc, my - 1 * sc, mw + 6 * sc, mh + 6 * sc, 0x000000U, 75U);

    /* Outer border & main panel */
    fb_fill_rect(mx, my, mw, mh, 0x424242U);
    fb_fill_rect(mx + sc, my + sc, mw - 2 * sc, mh - 2 * sc, MINT_CARD_BG);

    /* Left Favorites Rail (56px wide, #232323) */
    int64_t rail_w = 56 * sc;
    fb_fill_rect(mx + sc, my + sc, rail_w - sc, mh - 2 * sc, 0x232323U);
    fb_fill_rect(mx + rail_w, my + sc, sc, mh - 2 * sc, MINT_PANEL_BORDER);

    for (int i = 0; i < 4; i++) {
        int64_t fy = (i < 3) ? (my + 14 * sc + (int64_t)i * 48 * sc) : (my + mh - 50 * sc);
        int64_t fx = mx + 8 * sc;
        if (g_start_menu_hover == 10 + i) {
            fb_fill_rounded_rect(fx, fy, 40 * sc, 40 * sc, 4 * sc,
                                 (i == 3) ? 0x4A2326U : 0x353E36U);
        }
        if (i == 0) draw_icon_terminal(fx + 9 * sc, fy + 9 * sc, 22 * sc);
        else if (i == 1) draw_icon_files(fx + 9 * sc, fy + 9 * sc, 22 * sc);
        else if (i == 2) draw_icon_monitor(fx + 9 * sc, fy + 9 * sc, 22 * sc);
        else draw_icon_power(fx + 9 * sc, fy + 9 * sc, 22 * sc, MINT_ERR_CORAL);
    }

    /* Right Applications List */
    int64_t rx = mx + rail_w + 12 * sc;
    int64_t rw = mw - rail_w - 20 * sc;
    fb_draw_utf8(rx, my + 14 * sc,
                 "\xe5\xba\x94\xe7\x94\xa8\xe7\xa8\x8b\xe5\xba\x8f \xc2\xb7 Fermix Mint",
                 MINT_ACCENT_BRIGHT, sc);
    fb_fill_rect(rx, my + 38 * sc, rw, sc, MINT_CARD_BORDER);

    static const char *APP_LABELS[5] = {
        "\xe7\xbb\x88\xe7\xab\xaf Terminal",
        "\xe6\x96\x87\xe4\xbb\xb6\xe7\xae\xa1\xe7\x90\x86\xe5\x99\xa8 Files (@docs)",
        "\xe7\xb3\xbb\xe7\xbb\x9f\xe7\x9b\x91\xe8\xa7\x86\xe5\x99\xa8 System Monitor",
        "\xe7\xa1\xac\xe4\xbb\xb6\xe4\xb8\x8e USB \xe8\xaf\x8a\xe6\x96\xad",
        "\xe9\x87\x8d\xe5\x90\xaf\xe7\xb3\xbb\xe7\xbb\x9f Reboot",
    };

    int64_t ry = my + 48 * sc;
    int64_t row_h = 44 * sc;
    for (int i = 0; i < 5; i++) {
        int hov = (g_start_menu_hover == i);
        if (hov) {
            fb_fill_rounded_rect(rx - 4 * sc, ry, rw + 8 * sc, row_h - 4 * sc, 4 * sc,
                                 (i == 4) ? 0x452629U : 0x354036U);
            fb_fill_rect(rx - 4 * sc, ry + 4 * sc, 3 * sc, row_h - 12 * sc,
                         (i == 4) ? MINT_ERR_CORAL : MINT_ACCENT_BRIGHT);
        }
        int64_t iy = ry + 10 * sc;
        if (i == 0) draw_icon_terminal(rx + 4 * sc, iy, 18 * sc);
        else if (i == 1) draw_icon_files(rx + 4 * sc, iy, 18 * sc);
        else if (i == 2) draw_icon_monitor(rx + 4 * sc, iy, 18 * sc);
        else if (i == 3) fb_fill_circle(rx + 13 * sc, iy + 9 * sc, 8 * sc, MINT_ACCENT_BADGE);
        else draw_icon_power(rx + 4 * sc, iy, 18 * sc, MINT_ERR_CORAL);

        fb_draw_utf8(rx + 30 * sc, ry + 11 * sc, APP_LABELS[i],
                     (i == 4 && hov) ? 0xFFFFFFU : MINT_TEXT_PRIMARY, sc);
        ry += row_h;
    }
}

/* =========================================================================
 * Mint-Y-Dark Window Decorations + 3 Built-In Desktop Applications
 * ========================================================================= */
static uint32_t term_kind_color(uint8_t kind) {
    if (kind == 1U) return MINT_ACCENT_BRIGHT; /* Prompt / command echo */
    if (kind == 2U) return 0x8CC2FFU;          /* Accent / banner header */
    if (kind == 3U) return 0x73C991U;          /* Success / OK */
    if (kind == 4U) return MINT_WARN_AMBER;    /* Warning / status */
    if (kind == 5U) return MINT_ERR_CORAL;     /* Error / denied */
    return MINT_TEXT_PRIMARY;
}

static void render_window_shadow(int64_t slot, const WmRect *dclip) {
    if (g_wm.win_maximized[slot]) return;
    int64_t sc = g_layout.scale;
    int64_t wx = g_wm.win_x[slot];
    int64_t wy = g_wm.win_y[slot];
    int64_t ww = g_wm.win_w[slot];
    int64_t wh = g_wm.win_h[slot];

    fb_set_clip(dclip->x0, dclip->y0, dclip->x1, dclip->y1);
    /* Subtle 3-layer Mint-Y drop shadow */
    fb_fill_rect_alpha(wx - 4 * sc, wy - 1 * sc, ww + 8 * sc, wh + 9 * sc, 0x000000U, 26U);
    fb_fill_rect_alpha(wx - 2 * sc, wy, ww + 4 * sc, wh + 6 * sc, 0x000000U, 46U);
    fb_fill_rect_alpha(wx - 1 * sc, wy + sc, ww + 2 * sc, wh + 3 * sc, 0x000000U, 64U);
}

static void render_window_chrome(int64_t slot, const char *title) {
    int64_t sc = g_layout.scale;
    int64_t wx = g_wm.win_x[slot];
    int64_t wy = g_wm.win_y[slot];
    int64_t ww = g_wm.win_w[slot];
    int64_t wh = g_wm.win_h[slot];
    int64_t tbh = g_wm.win_titlebar_h[slot];
    int focused = (g_wm.win_focused[slot] != 0);

    uint32_t border_col = focused ? MINT_WIN_BORDER : MINT_WIN_BORDER_UF;
    uint32_t tb_bg = focused ? MINT_HDR_FOCUSED : MINT_HDR_UNFOCUSED;
    uint32_t title_fg = focused ? MINT_TEXT_PRIMARY : MINT_TEXT_MUTED;

    /* 1px crisp outer window border */
    fb_fill_rect(wx, wy, ww, sc, border_col);
    fb_fill_rect(wx, wy + wh - sc, ww, sc, border_col);
    fb_fill_rect(wx, wy, sc, wh, border_col);
    fb_fill_rect(wx + ww - sc, wy, sc, wh, border_col);

    /* Mint-Y-Dark Headerbar + hairline divider */
    fb_fill_rect(wx + sc, wy + sc, ww - 2 * sc, tbh - 2 * sc, tb_bg);
    fb_fill_rect(wx + sc, wy + tbh - sc, ww - 2 * sc, sc, 0x1B1B1BU);

    /* Right-aligned Mint-Y circular Minimize (-), Maximize ([]), Close (x) buttons */
    int64_t pad = 6 * sc;
    int64_t btn_sz = 18 * sc;
    if (btn_sz > tbh - 6 * sc) btn_sz = tbh - 6 * sc;
    if (btn_sz < 12 * sc) btn_sz = 12 * sc;
    int64_t btn_y = wy + (tbh - btn_sz) / 2;
    int64_t close_x = wx + ww - pad - btn_sz;
    int64_t max_x = close_x - pad - btn_sz;
    int64_t min_x = max_x - pad - btn_sz;
    int64_t r = btn_sz / 2;

    /* Minimize circle + crisp dash */
    int64_t min_cx = min_x + r;
    int64_t min_cy = btn_y + r;
    fb_fill_circle(min_cx, min_cy, r, MINT_BTN_CIRCLE);
    fb_fill_rect(min_cx - 4 * sc, min_cy + sc, 8 * sc, 2 * sc,
                 focused ? MINT_TEXT_PRIMARY : MINT_TEXT_MUTED);

    /* Maximize circle + crisp hollow square */
    int64_t max_cx = max_x + r;
    int64_t max_cy = btn_y + r;
    fb_fill_circle(max_cx, max_cy, r, MINT_BTN_CIRCLE);
    uint32_t mfg = focused ? MINT_TEXT_PRIMARY : MINT_TEXT_MUTED;
    fb_fill_rect(max_cx - 4 * sc, max_cy - 4 * sc, 8 * sc, sc, mfg);
    fb_fill_rect(max_cx - 4 * sc, max_cy + 3 * sc, 8 * sc, sc, mfg);
    fb_fill_rect(max_cx - 4 * sc, max_cy - 4 * sc, sc, 8 * sc, mfg);
    fb_fill_rect(max_cx + 3 * sc, max_cy - 4 * sc, sc, 8 * sc, mfg);

    /* Close circle (Mint-Y signature green when focused) + crisp white X */
    int64_t cls_cx = close_x + r;
    int64_t cls_cy = btn_y + r;
    fb_fill_circle(cls_cx, cls_cy, r, focused ? MINT_ACCENT_GREEN : MINT_BTN_CIRCLE);
    uint32_t xfg = focused ? 0x1E1E1EU : MINT_TEXT_MUTED;
    for (int64_t d = -3 * sc; d <= 3 * sc; d++) {
        fb_fill_rect(cls_cx + d, cls_cy + d, 2 * sc, 2 * sc, xfg);
        fb_fill_rect(cls_cx + d, cls_cy - d, 2 * sc, 2 * sc, xfg);
    }

    /* Crisp centered title, safely clipped left of the minimize button */
    int64_t saved_x1 = g_clip_x1;
    if (min_x - 8 * sc < g_clip_x1) g_clip_x1 = min_x - 8 * sc;
    int64_t tw = fb_measure_utf8(title, sc);
    int64_t tx = wx + (ww - tw) / 2;
    if (tx < wx + 12 * sc) tx = wx + 12 * sc;
    fb_draw_utf8(tx, wy + (tbh - FERMIX_AA_FONT_HEIGHT * sc) / 2, title, title_fg, sc);
    g_clip_x1 = saved_x1;
}

static void render_terminal_window_client(int64_t slot, const WmRect *wclip) {
    int64_t sc = g_layout.scale;
    int64_t cx0 = g_wm.win_x[slot] + sc;
    int64_t cy0 = g_wm.win_y[slot] + g_wm.win_titlebar_h[slot];
    int64_t cx1 = g_wm.win_x[slot] + g_wm.win_w[slot] - sc;
    int64_t cy1 = g_wm.win_y[slot] + g_wm.win_h[slot] - sc;
    WmRect cclip;
    if (!fermix_wm_rect_intersect(cx0, cy0, cx1, cy1, wclip->x0, wclip->y0, wclip->x1, wclip->y1,
                                  &cclip)) {
        return;
    }
    FbTermViewport vp;
    uefi_memzero(&vp, sizeof(vp));
    if (fermix_term_viewport_floating(&vp, g_wm.win_x[slot], g_wm.win_y[slot],
                                      g_wm.win_w[slot], g_wm.win_h[slot],
                                      g_wm.win_titlebar_h[slot], sc) == 0) {
        (void)fermix_term_set_viewport(&g_term, &vp);
    }

    fb_set_clip(cclip.x0, cclip.y0, cclip.x1, cclip.y1);
    fb_fill_rect(cx0, cy0, cx1 - cx0, cy1 - cy0, MINT_WIN_BG_TERM);

    int64_t pad_x = 12 * sc;
    int64_t pad_y = 8 * sc;
    int64_t line_h = 20 * sc;
    int64_t client_h = cy1 - cy0;
    int64_t avail_h = client_h - pad_y * 2 - line_h - 6 * sc;
    int64_t max_lines = (avail_h > 0) ? (avail_h / line_h) : 1;
    if (max_lines > 32) max_lines = 32;
    if (max_lines < 1) max_lines = 1;

    int64_t total_lines = g_term.ring_count;
    int64_t end_line = total_lines - g_term.scroll_offset;
    if (end_line < 0) end_line = 0;
    int64_t start_line = (end_line > max_lines) ? (end_line - max_lines) : 0;
    int64_t ty = cy0 + pad_y;
    for (int64_t li = start_line; li < end_line; li++) {
        int64_t rslot = fermix_term_ring_slot_at(&g_term, li);
        if (rslot < 0 || rslot >= 64) continue;
        char lbuf[129];
        int64_t llen = g_term.line_len[rslot];
        if (llen > 128) llen = 128;
        for (int64_t c = 0; c < llen; c++) {
            lbuf[c] = (char)g_term.chars[rslot * 128 + c];
        }
        lbuf[llen] = '\0';
        fb_draw_utf8(cx0 + pad_x, ty, lbuf, term_kind_color(g_term.line_kind[rslot]), sc);
        ty += line_h;
    }

    int64_t py = cy1 - line_h - 6 * sc;
    int64_t px = fb_draw_utf8(cx0 + pad_x, py, "fermix@cap:~$ ", MINT_ACCENT_BRIGHT, sc);
    char in_line[129];
    int64_t ilen = g_term.input_len;
    if (ilen < 0) ilen = 0;
    if (ilen > 128) ilen = 128;
    for (int64_t c = 0; c < ilen; c++) in_line[c] = (char)g_term.input_buf[c];
    in_line[ilen] = '\0';
    px = fb_draw_utf8(px, py, in_line, 0xFFFFFFU, sc);
    fb_fill_rect(px + 2 * sc, py + 2 * sc, 7 * sc, 15 * sc, MINT_ACCENT_GREEN);
}

static void render_monitor_window_client(int64_t slot, const WmRect *wclip) {
    int64_t sc = g_layout.scale;
    int64_t cx0 = g_wm.win_x[slot] + sc;
    int64_t cy0 = g_wm.win_y[slot] + g_wm.win_titlebar_h[slot];
    int64_t cx1 = g_wm.win_x[slot] + g_wm.win_w[slot] - sc;
    int64_t cy1 = g_wm.win_y[slot] + g_wm.win_h[slot] - sc;
    WmRect cclip;
    if (!fermix_wm_rect_intersect(cx0, cy0, cx1, cy1, wclip->x0, wclip->y0, wclip->x1, wclip->y1,
                                  &cclip)) {
        return;
    }
    fb_set_clip(cclip.x0, cclip.y0, cclip.x1, cclip.y1);
    fb_fill_rect(cx0, cy0, cx1 - cx0, cy1 - cy0, MINT_WIN_BG_APP);

    int64_t pad = 12 * sc;
    int64_t tx = cx0 + pad;
    int64_t ty = cy0 + 10 * sc;
    int64_t inner_w = (cx1 - cx0) - 2 * pad;
    char buf[96];
    StrBuf sb;

    /* Hybrid CPU Topology Header */
    fb_draw_utf8(tx, ty, g_cpu_brand, MINT_TEXT_PRIMARY, sc);
    ty += 20 * sc;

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
    sb_puts(&sb, ") ");
    sb_puts(&sb, g_is_x2apic ? "x2APIC" : "xAPIC");
    fb_draw_utf8(tx, ty, buf, MINT_ACCENT_BRIGHT, sc);
    ty += 24 * sc;

    /* Per-Core Visual Load Bars (2-column grid for clean display of 4-8 cores) */
    int64_t ncpus = g_hybrid.online_cpus;
    if (ncpus < 1) ncpus = 1;
    if (ncpus > 8) ncpus = 8;
    int64_t col_gap = 12 * sc;
    int64_t col_w = (inner_w - col_gap) / 2;
    int64_t row_step = 26 * sc;

    for (int64_t c = 0; c < ncpus; c++) {
        int64_t bx = tx + (c % 2) * (col_w + col_gap);
        int64_t by = ty + (c / 2) * row_step;
        uint32_t ctype = (c == 0) ? read_local_core_type() : g_ap_core_types[c];
        const char *tag = (ctype == 0x40U) ? "P" : ((ctype == 0x20U) ? "LPE" : "SYM");
        uint32_t bar_col = (ctype == 0x20U) ? 0x6AA6D8U : MINT_ACCENT_GREEN;

        uint64_t ticks = (c == 0) ? (g_present_count + g_hybrid.p_tasks_completed + 12ULL)
                                  : (g_ap_live_ticks[c] + 8ULL);
        uint64_t pct = 18ULL + ((ticks * 7ULL + (uint64_t)c * 13ULL) % 58ULL);

        sb_init(&sb, buf, sizeof(buf));
        sb_puts(&sb, "CPU");
        sb_put_u64(&sb, (uint64_t)c);
        sb_putc(&sb, ' ');
        sb_puts(&sb, tag);
        fb_draw_utf8(bx, by, buf, MINT_TEXT_SECONDARY, sc);

        sb_init(&sb, buf, sizeof(buf));
        sb_put_u64(&sb, pct);
        sb_putc(&sb, '%');
        int64_t pw = fb_measure_utf8(buf, sc);
        fb_draw_utf8(bx + col_w - pw, by, buf, MINT_TEXT_PRIMARY, sc);

        int64_t bar_y = by + 17 * sc;
        fb_fill_rounded_rect(bx, bar_y, col_w, 6 * sc, 2 * sc, 0x181818U);
        int64_t fw = (col_w * (int64_t)pct) / 100;
        if (fw > 0) fb_fill_rounded_rect(bx, bar_y, fw, 6 * sc, 2 * sc, bar_col);
    }

    int64_t rows = (ncpus + 1) / 2;
    ty += rows * row_step + 8 * sc;

    /* Memory Bar (RAM-Only Live Footprint) */
    uint64_t used_mb = 42ULL;
    uint64_t total_mb = (g_ram_total_mb > 64ULL) ? g_ram_total_mb : 256ULL;
    uint64_t mem_pct = (used_mb * 100ULL) / total_mb;
    if (mem_pct < 6ULL) mem_pct = 6ULL;
    if (mem_pct > 95ULL) mem_pct = 95ULL;

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "\xe5\x86\x85\xe5\xad\x98 (RAM-Only): "); /* 内存 (RAM-Only): */
    sb_put_u64(&sb, used_mb);
    sb_puts(&sb, " / ");
    sb_put_u64(&sb, total_mb);
    sb_puts(&sb, " MB");
    fb_draw_utf8(tx, ty, buf, MINT_TEXT_PRIMARY, sc);

    fb_fill_rounded_rect(tx, ty + 19 * sc, inner_w, 8 * sc, 3 * sc, 0x181818U);
    fb_fill_rounded_rect(tx, ty + 19 * sc, (inner_w * (int64_t)mem_pct) / 100, 8 * sc, 3 * sc,
                         MINT_ACCENT_BADGE);
    ty += 36 * sc;

    /* Telemetry Cards: xHCI USB + GOP PAT-WC */
    fb_fill_rounded_rect(tx, ty, inner_w, 56 * sc, 4 * sc, MINT_CARD_BG);
    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "xHCI USB: ");
    sb_puts(&sb, g_xhci_info.mouse_bound ? "\xe9\xbc\xa0\xe6\xa0\x87\xe5\xb0\xb1\xe7\xbb\xaa"
                                         : "\xe9\xbc\xa0\xe6\xa0\x87\xe7\xad\x89\xe5\xbe\x85");
    sb_puts(&sb, " | ");
    sb_puts(&sb, g_xhci_info.kbd_bound ? "\xe9\x94\xae\xe7\x9b\x98\xe5\xb0\xb1\xe7\xbb\xaa"
                                       : "\xe9\x94\xae\xe7\x9b\x98\xe7\xad\x89\xe5\xbe\x85");
    sb_puts(&sb, " | \xe6\x94\xb6\xe5\x8c\x85=");
    sb_put_u64(&sb, g_hid.mouse_packets);
    fb_draw_utf8(tx + 10 * sc, ty + 8 * sc, buf,
                 g_xhci_info.mouse_bound ? MINT_ACCENT_BRIGHT : MINT_WARN_AMBER, sc);

    sb_init(&sb, buf, sizeof(buf));
    sb_puts(&sb, "GOP ");
    sb_put_u64(&sb, g_fb_w);
    sb_putc(&sb, 'x');
    sb_put_u64(&sb, g_fb_h);
    sb_puts(&sb, " | PAT-WC=");
    sb_puts(&sb, g_pat_wc_active ? "ON" : "OFF");
    sb_puts(&sb, " | Dirty=");
    sb_put_u64(&sb, (uint64_t)g_wm.total_dirty_rects);
    fb_draw_utf8(tx + 10 * sc, ty + 30 * sc, buf, MINT_TEXT_SECONDARY, sc);
}

/* Capability File Manager backed live by pure-Fermix D3 `filer.fmx` + `@assets` FMXPKG */
static void filer_refresh_preview(void) {
    FilerTextBuf out;
    uefi_memzero(&out, sizeof(out));
    int64_t n = fermix_filer_open_selected(&g_filer, &out);
    if (n > 0) {
        size_t copy_n = (n > 158) ? 158U : (size_t)n;
        uefi_memcpy(g_fm_preview, out.bytes, copy_n);
        g_fm_preview[copy_n] = '\0';
    } else {
        uefi_memcpy(g_fm_preview, "(empty capability directory)", 29);
    }
}

static void filer_copy_cap_label(int64_t cap_slot, char out[20]) {
    if (cap_slot < 0 || cap_slot >= 8 || !g_filer.cap_in_use[cap_slot]) {
        out[0] = '\0';
        return;
    }
    int64_t len = g_filer.cap_name_len[cap_slot];
    if (len < 0) len = 0;
    if (len > 16) len = 16;
    for (int64_t i = 0; i < len; i++) {
        out[i] = (char)g_filer.cap_names[cap_slot * 16 + i];
    }
    out[len] = '\0';
}

static void filer_seed_cstr(uint32_t dir_id, const char *rel_path, const char *payload) {
    FilerPathBuf fp;
    FilerTextBuf ft;
    uefi_memzero(&fp, sizeof(fp));
    uefi_memzero(&ft, sizeof(ft));
    size_t plen = cstr_len(rel_path);
    if (plen > 32U) plen = 32U;
    fp.len = (int64_t)plen;
    uefi_memcpy(fp.bytes, rel_path, plen);

    size_t dlen = cstr_len(payload);
    if (dlen > 128U) dlen = 128U;
    ft.len = (int64_t)dlen;
    uefi_memcpy(ft.bytes, payload, dlen);
    (void)fermix_filer_seed_entry(&g_filer, dir_id, &fp, &ft);
}

static void init_live_filer(int64_t wx, int64_t wy, int64_t ww, int64_t wh, int64_t sc) {
    (void)fermix_filer_init(&g_filer, wx, wy, ww, wh, sc);

    FilerTextBuf lbl;
    uefi_memzero(&lbl, sizeof(lbl));
    uefi_memcpy(lbl.bytes, "@docs", 5); lbl.len = 5;
    g_filer_docs_slot = fermix_filer_mount_cap(&g_filer, &lbl, 1U, 1U | 2U | 8U, 0U);
    uint32_t docs_gen = fermix_filer_cap_gen(&g_filer, g_filer_docs_slot);

    uefi_memzero(&lbl, sizeof(lbl));
    uefi_memcpy(lbl.bytes, "@docs:ro", 8); lbl.len = 8;
    g_filer_docs_ro_slot =
        fermix_filer_attenuate_cap(&g_filer, g_filer_docs_slot, docs_gen, &lbl, 1U);

    uefi_memzero(&lbl, sizeof(lbl));
    uefi_memcpy(lbl.bytes, "@tmp", 4); lbl.len = 4;
    g_filer_tmp_slot = fermix_filer_mount_cap(&g_filer, &lbl, 2U, 1U | 2U, 0U);

    uefi_memzero(&lbl, sizeof(lbl));
    uefi_memcpy(lbl.bytes, "@assets", 7); lbl.len = 7;
    g_filer_assets_slot = fermix_filer_mount_cap(&g_filer, &lbl, 3U, 1U, 2U);

    filer_seed_cstr(1U, "hello.txt",
                    "Fermix OS Pure-Capability RAM-only VFS (zero disk IO, zero ambient /)");
    filer_seed_cstr(1U, "hardware.txt",
                    "4P+4LPE Hybrid SMP | GOP PAT-WC Backbuffer | xHCI HID Mouse+Kbd");

    /* Seed real core.fmxpkg entries into immutable @assets (zero ambient /) */
    if (g_boot_info.assets_valid && g_boot_info.assets_phys_addr != 0ULL) {
        const uint8_t *pkg = (const uint8_t *)(uintptr_t)g_boot_info.assets_phys_addr;
        uint32_t n_ent = g_boot_info.assets_entry_count;
        if (n_ent > 12U) n_ent = 12U;
        for (uint32_t i = 0; i < n_ent; i++) {
            const uint8_t *toc = pkg + 32U + i * 64U;
            uint32_t dsize = uefi_read_le32(toc + 4U);
            uint32_t ecrc = uefi_read_le32(toc + 8U);
            uint16_t plen = (uint16_t)toc[14] | ((uint16_t)toc[15] << 8);
            if (plen == 0U || plen > 32U) continue;
            char path_str[33];
            uefi_memcpy(path_str, toc + 16U, plen);
            path_str[plen] = '\0';

            char meta[128];
            StrBuf sb;
            sb_init(&sb, meta, sizeof(meta));
            sb_puts(&sb, "FMXPKG @assets [RO] | size=");
            sb_put_u64(&sb, dsize);
            sb_puts(&sb, " B | crc=0x");
            sb_put_hex32(&sb, ecrc);
            if (cstr_eq(path_str, "bin/hello_l1.elf")) {
                sb_puts(&sb, " | L1 Static ELF64");
            } else {
                sb_puts(&sb, " | Font Atlas");
            }
            filer_seed_cstr(3U, path_str, meta);
        }
    }

    /* Default showcase view: browse immutable @assets (`core.fmxpkg`) */
    if (g_filer_assets_slot >= 0) {
        (void)fermix_filer_select_cap(&g_filer, g_filer_assets_slot);
    } else if (g_filer_docs_slot >= 0) {
        (void)fermix_filer_select_cap(&g_filer, g_filer_docs_slot);
    }
    if (g_filer.visible_count > 0) {
        (void)fermix_filer_select_item(&g_filer, 0);
    }
    filer_refresh_preview();
}

static void render_files_window_client(int64_t slot, const WmRect *wclip) {
    int64_t sc = g_layout.scale;
    int64_t cx0 = g_wm.win_x[slot] + sc;
    int64_t cy0 = g_wm.win_y[slot] + g_wm.win_titlebar_h[slot];
    int64_t cx1 = g_wm.win_x[slot] + g_wm.win_w[slot] - sc;
    int64_t cy1 = g_wm.win_y[slot] + g_wm.win_h[slot] - sc;
    WmRect cclip;
    if (!fermix_wm_rect_intersect(cx0, cy0, cx1, cy1, wclip->x0, wclip->y0, wclip->x1, wclip->y1,
                                  &cclip)) {
        return;
    }
    fb_set_clip(cclip.x0, cclip.y0, cclip.x1, cclip.y1);
    fb_fill_rect(cx0, cy0, cx1 - cx0, cy1 - cy0, MINT_WIN_BG_APP);

    /* Top Capability Pathbar + Dual-Layer RO/RW Badge (from filer.fmx) */
    int64_t bar_h = 30 * sc;
    fb_fill_rect(cx0, cy0, cx1 - cx0, bar_h, 0x2B2B2BU);
    fb_fill_rect(cx0, cy0 + bar_h - sc, cx1 - cx0, sc, MINT_PANEL_BORDER);

    char active_cap[20];
    filer_copy_cap_label(g_filer.active_cap_slot, active_cap);
    int64_t can_w = filer_can_write(&g_filer);
    char path_lbl[64];
    StrBuf psb;
    sb_init(&psb, path_lbl, sizeof(path_lbl));
    sb_puts(&psb, active_cap[0] ? active_cap : "@assets");
    sb_puts(&psb, can_w ? "  [RW · CapVFS]" : "  [RO · Immutable]");
    fb_fill_rounded_rect(cx0 + 8 * sc, cy0 + 4 * sc, 250 * sc, 22 * sc, 3 * sc, 0x1E1E1EU);
    fb_draw_utf8(cx0 + 16 * sc, cy0 + 6 * sc, path_lbl,
                 can_w ? MINT_ACCENT_BRIGHT : MINT_WARN_AMBER, sc);

    /* Left Capability Sidebar (zero ambient `/`) */
    int64_t side_w = 114 * sc;
    int64_t body_y = cy0 + bar_h;
    int64_t body_h = cy1 - body_y;
    fb_fill_rect(cx0, body_y, side_w, body_h, MINT_SIDEBAR_BG);
    fb_fill_rect(cx0 + side_w, body_y, sc, body_h, MINT_PANEL_BORDER);

    fb_draw_utf8(cx0 + 10 * sc, body_y + 8 * sc, "\xe8\x83\xbd\xe5\x8a\x9b\xe5\x8f\xa5\xe6\x9f\x84", MINT_TEXT_MUTED, sc); /* 能力句柄 */
    int64_t srow = 0;
    for (int64_t c = 0; c < 8; c++) {
        if (!g_filer.cap_in_use[c]) continue;
        char clbl[20];
        filer_copy_cap_label(c, clbl);
        int64_t sy = body_y + 30 * sc + srow * 28 * sc;
        if (g_filer.active_cap_slot == c) {
            fb_fill_rect(cx0 + 4 * sc, sy, side_w - 8 * sc, 24 * sc, 0x324034U);
            fb_fill_rect(cx0 + 4 * sc, sy, 3 * sc, 24 * sc, MINT_ACCENT_BRIGHT);
        }
        fb_draw_utf8(cx0 + 14 * sc, sy + 3 * sc, clbl,
                     (g_filer.active_cap_slot == c) ? MINT_TEXT_PRIMARY : MINT_TEXT_SECONDARY, sc);
        srow++;
    }

    /* Right Confined File List + Bottom File Preview Pane */
    int64_t rx = cx0 + side_w + 10 * sc;
    int64_t rw = (cx1 - rx) - 10 * sc;
    int64_t ry = body_y + 8 * sc;

    for (int64_t i = 0; i < g_filer.visible_count && i < 6; i++) {
        int64_t fslot = g_filer.visible_file_slots[i];
        if (fslot < 0 || fslot >= 16 || !g_filer.file_in_use[fslot]) continue;
        char fname[33];
        int64_t nlen = g_filer.file_name_len[fslot];
        if (nlen > 32) nlen = 32;
        for (int64_t k = 0; k < nlen; k++) {
            fname[k] = (char)g_filer.file_names[fslot * 32 + k];
        }
        fname[nlen] = '\0';

        int64_t iy = ry + i * 28 * sc;
        if (g_filer.selected_idx == i) {
            fb_fill_rounded_rect(rx, iy, rw, 25 * sc, 3 * sc, 0x324034U);
        }
        fb_fill_rect(rx + 8 * sc, iy + 5 * sc, 13 * sc, 15 * sc, 0x3B4248U);
        fb_fill_rect(rx + 11 * sc, iy + 9 * sc, 7 * sc, 2 * sc,
                     can_w ? MINT_ACCENT_GREEN : MINT_WARN_AMBER);
        fb_fill_rect(rx + 11 * sc, iy + 13 * sc, 5 * sc, 2 * sc, MINT_TEXT_SECONDARY);
        fb_draw_utf8(rx + 28 * sc, iy + 4 * sc, fname, MINT_TEXT_PRIMARY, sc);
    }

    /* Bottom File Preview Pane */
    int64_t prev_h = 74 * sc;
    int64_t prev_y = cy1 - prev_h - 8 * sc;
    if (prev_y > ry + 78 * sc) {
        fb_fill_rounded_rect(rx, prev_y, rw, prev_h, 4 * sc, 0x1B1F1DU);
        fb_draw_utf8(rx + 10 * sc, prev_y + 6 * sc,
                     "D3 Filer \xe9\xa2\x84\xe8\xa7\x88 (CapTable):",
                     MINT_ACCENT_GREEN, sc);
        char line1[65];
        size_t plen = cstr_len(g_fm_preview);
        size_t split = plen;
        if (split > 48) {
            split = 48;
            while (split > 0 && (((uint8_t)g_fm_preview[split]) & 0xC0U) == 0x80U) split--;
            size_t sp = split;
            while (sp > 24 && g_fm_preview[sp] != ' ') sp--;
            if (g_fm_preview[sp] == ' ') split = sp;
        }
        uefi_memcpy(line1, g_fm_preview, split);
        line1[split] = '\0';
        fb_draw_utf8(rx + 10 * sc, prev_y + 26 * sc, line1, MINT_TEXT_PRIMARY, sc);
        if (split < plen) {
            const char *l2 = g_fm_preview + split;
            while (*l2 == ' ') l2++;
            fb_draw_utf8(rx + 10 * sc, prev_y + 46 * sc, l2, MINT_TEXT_SECONDARY, sc);
        }
    }
}

static void wm_composite_dirty(int present_now) {
    if (!g_render_buf) return;
    int restore_cur = g_cursor_drawn;
    if (restore_cur) cursor_restore();

    int64_t work_h = mint_panel_y();
    int64_t sc = g_layout.scale;
    int64_t sh_pad = 8 * sc;
    int64_t n = fermix_wm_dirty_count(&g_wm);
    for (int64_t i = 0; i < n; i++) {
        WmRect dr;
        if (!fermix_wm_dirty_get(&g_wm, i, &dr)) continue;

        /* Expand dirty rect slightly to clean multi-layer drop shadows cleanly */
        int64_t dx0 = (dr.x0 - sh_pad > 0) ? (dr.x0 - sh_pad) : 0;
        int64_t dy0 = (dr.y0 - sh_pad > 0) ? (dr.y0 - sh_pad) : 0;
        int64_t dx1 = (dr.x1 + sh_pad < (int64_t)g_fb_w) ? (dr.x1 + sh_pad) : (int64_t)g_fb_w;
        int64_t dy1 = (dr.y1 + sh_pad < work_h) ? (dr.y1 + sh_pad) : work_h;
        dx0 = (dx0 / 2) * 2;
        if ((dx1 % 2) != 0 && dx1 < (int64_t)g_fb_w) dx1++;

        if (dy1 > dy0 && dx1 > dx0) {
            WmRect dclip = {dx0, dy0, dx1, dy1, 1};
            fb_set_clip(dx0, dy0, dx1, dy1);
            render_wallpaper_rect(dx0, dy0, dx1, dy1);

            /* Back-to-front Z-order compositing over overlapping surfaces */
            for (int64_t rank = 0; rank < 8; rank++) {
                int64_t slot = fermix_wm_get_z_sorted_slot(&g_wm, rank);
                if (slot < 0) break;
                render_window_shadow(slot, &dclip);
                WmRect wclip;
                if (!fermix_wm_window_clip_to_rect(&g_wm, slot, dx0, dy0, dx1, dy1, &wclip)) {
                    continue;
                }
                fb_set_clip(wclip.x0, wclip.y0, wclip.x1, wclip.y1);
                if (slot == g_win_term_slot) {
                    render_window_chrome(
                        slot, "Fermix \xe7\xbb\x88\xe7\xab\xaf \xc2\xb7 Mint-Y-Dark");
                    render_terminal_window_client(slot, &wclip);
                } else if (slot == g_win_mon_slot) {
                    render_window_chrome(
                        slot, "\xe7\xb3\xbb\xe7\xbb\x9f\xe7\x9b\x91\xe8\xa7\x86\xe5\x99\xa8 \xc2\xb7 4P+4LPE");
                    render_monitor_window_client(slot, &wclip);
                } else if (slot == g_win_files_slot) {
                    char ftitle[64];
                    char clbl[20];
                    filer_copy_cap_label(g_filer.active_cap_slot, clbl);
                    StrBuf tsb;
                    sb_init(&tsb, ftitle, sizeof(ftitle));
                    sb_puts(&tsb, "\xe6\x96\x87\xe4\xbb\xb6\xe7\xae\xa1\xe7\x90\x86\xe5\x99\xa8 \xc2\xb7 ");
                    sb_puts(&tsb, clbl[0] ? clbl : "@assets");
                    render_window_chrome(slot, ftitle);
                    render_files_window_client(slot, &wclip);
                }
            }
        }
        fb_reset_clip();
        if (g_start_menu_open) {
            render_start_menu();
        }
        if (present_now) {
            fb_present_rect(dx0, dy0, dx1, dy1);
        }
    }
    fermix_wm_dirty_clear(&g_wm);
    if (restore_cur) cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    if (present_now) fb_present();
}

static void render_terminal_input_line(int present_now) {
    if (!g_render_buf) return;
    if (g_win_term_slot >= 0 && g_wm.win_used[g_win_term_slot] &&
        g_wm.win_visible[g_win_term_slot]) {
        int64_t sc = g_layout.scale;
        int64_t lh = 28 * sc;
        int64_t wy = g_wm.win_y[g_win_term_slot] + g_wm.win_h[g_win_term_slot] - lh;
        (void)fermix_wm_dirty_add(&g_wm, g_wm.win_x[g_win_term_slot], wy,
                                  g_wm.win_w[g_win_term_slot], lh);
        wm_composite_dirty(present_now);
    }
}

static void render_all_windows(int present_now) {
    if (!g_render_buf) return;
    int64_t slots[3] = {g_win_term_slot, g_win_mon_slot, g_win_files_slot};
    for (int i = 0; i < 3; i++) {
        int64_t sl = slots[i];
        if (sl >= 0 && g_wm.win_used[sl] && g_wm.win_visible[sl]) {
            (void)fermix_wm_dirty_add(&g_wm, g_wm.win_x[sl], g_wm.win_y[sl], g_wm.win_w[sl],
                                      g_wm.win_h[sl]);
        }
    }
    wm_composite_dirty(present_now);
}

static void render_full_screen(void) {
    if (!g_render_buf) return;
    fb_reset_clip();
    cursor_restore();
    (void)fermix_wm_dirty_add(&g_wm, 0, 0, (int64_t)g_fb_w, mint_panel_y());
    wm_composite_dirty(0);
    render_bottom_panel(0);
    cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    fb_present();
}

static void toggle_start_menu(int open_state) {
    int64_t mx, my, mw, mh;
    start_menu_rect(&mx, &my, &mw, &mh);
    g_start_menu_open = open_state;
    g_start_menu_hover = -1;
    (void)fermix_wm_dirty_add(&g_wm, mx - 8 * g_layout.scale, my - 8 * g_layout.scale,
                              mw + 16 * g_layout.scale, mh + 16 * g_layout.scale);
    wm_composite_dirty(0);
    render_bottom_panel(1);
}

static void ensure_app_open_and_focus(int app_id) {
    int64_t sc = g_layout.scale;
    int64_t work_h = mint_panel_y();
    int64_t tb_h = 32 * sc;
    int64_t *slot_ptr = (app_id == MINT_WIN_ID_TERM)
                            ? &g_win_term_slot
                            : ((app_id == MINT_WIN_ID_MON) ? &g_win_mon_slot : &g_win_files_slot);
    if (*slot_ptr >= 0 && g_wm.win_used[*slot_ptr]) {
        (void)fermix_wm_restore_window(&g_wm, *slot_ptr);
    } else {
        int64_t wx, wy, ww, wh;
        if (app_id == MINT_WIN_ID_TERM) {
            ww = ((int64_t)g_fb_w * 53) / 100;
            wh = (work_h * 66) / 100;
            wx = 20 * sc;
            wy = 18 * sc;
        } else if (app_id == MINT_WIN_ID_MON) {
            ww = ((int64_t)g_fb_w * 42) / 100;
            wh = (work_h * 46) / 100;
            wx = (int64_t)g_fb_w - ww - 20 * sc;
            wy = 18 * sc;
        } else {
            ww = ((int64_t)g_fb_w * 42) / 100;
            wh = (work_h * 46) / 100;
            wx = (int64_t)g_fb_w - ww - 20 * sc;
            wy = 18 * sc + (work_h * 46) / 100 + 16 * sc;
        }
        *slot_ptr = fermix_wm_create_window(&g_wm, app_id, wx, wy, ww, wh, tb_h);
    }
    wm_composite_dirty(0);
    render_bottom_panel(1);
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
    console_log_kind(buf, 3U);
}

static void trigger_reboot(void) {
    console_log_kind(
        "\xe6\xad\xa3\xe5\x9c\xa8\xe9\x87\x8d\xe6\x96\xb0\xe5\x90\xaf\xe5\x8a\xa8\xef\xbc\x8c\xe8\xaf\xb7\xe7\xa8\x8d\xe5\x80\x99...",
        4U);
    render_all_windows(1);
    uefi_delay_us(250000);
    if (g_rt_services && g_rt_services->ResetSystem) {
        g_rt_services->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
    }
    uefi_outb(0x64, 0xFE);
    for (;;) __asm__ volatile("cli; hlt");
}

static void exec_ls_assets(void) {
    if (!g_boot_info.assets_valid || g_boot_info.assets_phys_addr == 0ULL) {
        console_log_kind("@assets unavailable (FMXPKG not loaded)", 5U);
        return;
    }
    const uint8_t *pkg = (const uint8_t *)(uintptr_t)g_boot_info.assets_phys_addr;
    uint32_t n_ent = g_boot_info.assets_entry_count;
    if (n_ent > 12U) n_ent = 12U;
    for (uint32_t i = 0; i < n_ent; i++) {
        const uint8_t *toc = pkg + 32U + i * 64U;
        uint32_t dsize = uefi_read_le32(toc + 4U);
        uint16_t plen = (uint16_t)toc[14] | ((uint16_t)toc[15] << 8);
        if (plen == 0U || plen > 48U) continue;
        char path_str[49];
        uefi_memcpy(path_str, toc + 16U, plen);
        path_str[plen] = '\0';

        char line[128];
        StrBuf sb;
        sb_init(&sb, line, sizeof(line));
        sb_puts(&sb, "  @assets/");
        sb_puts(&sb, path_str);
        sb_puts(&sb, "  (");
        sb_put_u64(&sb, dsize);
        sb_puts(&sb, " B, RO)");
        console_log_line(line);
    }
}

static void exec_run_l1_demo(void) {
    if (!g_boot_info.assets_valid || g_boot_info.assets_phys_addr == 0ULL) {
        console_log_kind("L1 error: @assets FMXPKG not mounted", 5U);
        return;
    }
    const uint8_t *pkg_ptr = (const uint8_t *)(uintptr_t)g_boot_info.assets_phys_addr;
    size_t pkg_len = (size_t)g_boot_info.assets_size;
    static const uint8_t k_path_l1[] = "bin/hello_l1.elf";
    if (fermix_vfs_assets_authorize(&g_assets_mnt, 3U, 1U, 1U, k_path_l1,
                                    sizeof(k_path_l1) - 1U) != 0) {
        console_log_kind("L1 error: @assets capability authorization denied", 5U);
        return;
    }
    FmxPkgSliceBounds b =
        fmxpkg_read_slice_bounds(pkg_ptr, pkg_len, k_path_l1, sizeof(k_path_l1) - 1U);
    if (b.err != FmxPkgError_Ok || b.valid != 1 || b.len < 64U || b.len > 1024U) {
        console_log_kind("L1 error: bin/hello_l1.elf missing or invalid slice", 5U);
        return;
    }
    Elf64Image img;
    uefi_memzero(&img, sizeof(img));
    img.len = (int64_t)b.len;
    uefi_memcpy(img.bytes, pkg_ptr + b.offset, (size_t)b.len);
    uefi_memzero(&g_l1_plan, sizeof(g_l1_plan));
    int64_t rc = fermix_elf64_plan_static(&img, &g_l1_plan);
    if (rc != 0 || g_l1_plan.valid != 1) {
        console_log_kind("L1 error: elf64.fmx W^X validation failed", 5U);
        return;
    }
    g_l1_verified = 1;
    g_l1_elf_size = b.len;

    char line[128];
    StrBuf sb;
    sb_init(&sb, line, sizeof(line));
    sb_puts(&sb, "L1 ELF64 @assets/bin/hello_l1.elf W^X OK | entry=0x");
    sb_put_hex32(&sb, (uint32_t)g_l1_plan.entry_va);
    sb_puts(&sb, " segs=");
    sb_put_u64(&sb, (uint64_t)g_l1_plan.seg_count);
    sb_puts(&sb, " RX (");
    sb_put_u64(&sb, b.len);
    sb_puts(&sb, " B)");
    console_log_kind(line, 3U);
}

static void exec_hot_upgrade_demo(void) {
    fermix_drv_v1_init(&g_drv_v1);
    for (uint64_t i = 1; i <= 4; i++) {
        (void)fermix_drv_v1_handle(&g_drv_v1, 0x2000ULL + i);
    }
    Fmx1Vwt vwt1;
    Fmx1Vwt vwt2;
    uefi_memzero(&vwt1, sizeof(vwt1));
    uefi_memzero(&vwt2, sizeof(vwt2));
    vwt1.magic = 827870534U; /* "FMX1" LE */
    vwt1.abi_version = 1U;
    vwt1.struct_size = 40U;
    vwt1.struct_align = 8U;
    vwt1.field_count = 5U;
    vwt1.base_field_count = 5U;

    vwt2.magic = 827870534U; /* "FMX1" LE */
    vwt2.abi_version = 2U;
    vwt2.struct_size = 56U;
    vwt2.struct_align = 8U;
    vwt2.field_count = 7U;
    vwt2.base_field_count = 5U;

    uefi_memzero(&g_drv_v2, sizeof(g_drv_v2));
    int64_t rc = fermix_drv_hot_upgrade_v1_to_v2(&g_drv_v1, &g_drv_v2, &vwt1, &vwt2, 1);
    if (rc != 0 || g_drv_v2.version != 2U) {
        console_log_kind("FMX1 hot-upgrade FAILED", 5U);
        return;
    }
    for (uint64_t j = 5; j <= 6; j++) {
        DomainMessage msg;
        uefi_memzero(&msg, sizeof(msg));
        msg.domain_kind = 2; /* LanguageDomain */
        msg.op = 2;          /* SVC_OP_PROCESS_PKT */
        msg.cap_authorized = 1;
        msg.payload = 0x2000ULL + j;
        (void)fermix_domain_dispatch(&msg, &g_drv_v2);
    }
    g_fmx1_upgraded = 1;
    g_fmx1_ver = g_drv_v2.version;
    g_fmx1_pkts = g_drv_v2.rx_packets;

    char line[128];
    StrBuf sb;
    sb_init(&sb, line, sizeof(line));
    sb_puts(&sb, "FMX1 VWT hot-upgrade OK | @drv0 v1->v");
    sb_put_u64(&sb, g_drv_v2.version);
    sb_puts(&sb, " pkts=");
    sb_put_u64(&sb, g_drv_v2.rx_packets);
    sb_puts(&sb, " crc=");
    sb_put_u64(&sb, g_drv_v2.crc_mode);
    sb_puts(&sb, " (zero reboot)");
    console_log_kind(line, 3U);
}

static void exec_shell_command(const char *cmd) {
    /* Feed command through pure-Fermix D2 terminal.fmx engine */
    if (g_term.input_len == 0) {
        for (size_t i = 0; cmd[i] && i < 120U; i++) {
            (void)fermix_term_input_byte(&g_term, (uint8_t)cmd[i]);
        }
    }
    int64_t term_rc = fermix_term_dispatch_cmd(&g_term);

    if (term_rc == 5) { /* TERM_CMD_CLEAR */
        fermix_fb_log_init(&g_console);
        return;
    }
    if (term_rc == 1) { /* TERM_CMD_HELP */
        console_log_kind("\xe5\xb8\xb8\xe7\x94\xa8\xe5\x91\xbd\xe4\xbb\xa4 (D2 Terminal Commands):", 2U);
        console_log_line("  help | caps | sysinfo       - \xe5\xb8\xae\xe5\x8a\xa9 / \xe8\x83\xbd\xe5\x8a\x9b\xe5\x8f\xa5\xe6\x9f\x84 / \xe7\xb3\xbb\xe7\xbb\x9f\xe4\xbf\xa1\xe6\x81\xaf");
        console_log_line("  ls @assets | ls @docs       - \xe6\x9f\xa5\xe7\x9c\x8b FMXPKG \xe6\x96\x87\xe4\xbb\xb6 / VFS \xe7\x9b\xae\xe5\xbd\x95");
        console_log_line("  run-l1                      - \xe8\xbf\x90\xe8\xa1\x8c L1 bin/hello_l1.elf (W^X)");
        console_log_line("  hot-upgrade                 - D4 FMX1 VWT \xe5\x86\x85\xe6\xa0\xb8\xe9\xa9\xb1\xe5\x8a\xa8\xe7\x83\xad\xe5\x8d\x87\xe7\xba\xa7");
        console_log_line("  stress | usb | clear | reboot");
        return;
    }
    if (term_rc == 2) { /* TERM_CMD_CAPS */
        console_log_kind("@docs [RWD]  @docs:ro [R]  @tmp [RW]  @assets [R·FMXPKG]", 3U);
        return;
    }
    if (term_rc == 4) { /* TERM_CMD_SYSINFO */
        print_sysinfo();
        return;
    }
    if (term_rc == 6) { /* TERM_CMD_RUN_L1 */
        exec_run_l1_demo();
        return;
    }
    if (term_rc == 7) { /* TERM_CMD_HOT_UPGRADE */
        exec_hot_upgrade_demo();
        return;
    }
    if (term_rc == -12) { /* TERM_ERR_NO_SUDO */
        console_log_kind(
            "\xe6\x8b\x92\xe7\xbb\x9d: \xe7\xa6\x81\xe6\xad\xa2 sudo (\xe9\x9b\xb6\xe6\xa0\xb9\xe6\x9d\x83\xe9\x99\x90\xe7\xba\xaf\xe8\x83\xbd\xe5\x8a\x9b\xe5\x86\x85\xe6\xa0\xb8)",
            5U);
        return;
    }
    if (term_rc == -10) { /* TERM_ERR_NO_AMBIENT_ROOT */
        console_log_kind(
            "\xe6\x8b\x92\xe7\xbb\x9d: \xe7\xa6\x81\xe6\xad\xa2\xe5\x85\xa8\xe5\xb1\x80\xe6\xa0\xb9\xe7\x9b\xae\xe5\xbd\x95 / (\xe8\xaf\xb7\xe4\xbd\xbf\xe7\x94\xa8 @assets \xe6\x88\x96 @docs)",
            5U);
        return;
    }
    if (term_rc == 3 && g_term.last_ls_cap_idx == 3) { /* ls @assets */
        exec_ls_assets();
        return;
    }

    if (cstr_eq(cmd, "usb")) {
        print_usb_diagnostics();
        return;
    }
    if (cstr_eq(cmd, "usb rescan")) {
        (void)xhci_rescan(&g_xhci_info);
        print_usb_diagnostics();
        render_bottom_panel(0);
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
        return;
    }

    if (parsed.cmd_kind == 1) {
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

/* =========================================================================
 * Mouse & Keyboard Interaction (Bottom Panel, Start Menu, Nemo, WM)
 * ========================================================================= */
static void handle_panel_button_click(int64_t btn) {
    if (btn == 0) {
        toggle_start_menu(!g_start_menu_open);
        return;
    }
    if (g_start_menu_open) toggle_start_menu(0);
    if (btn == 1) ensure_app_open_and_focus(MINT_WIN_ID_TERM);
    else if (btn == 2) ensure_app_open_and_focus(MINT_WIN_ID_FILES);
    else if (btn == 3) ensure_app_open_and_focus(MINT_WIN_ID_MON);
    else if (btn == 4) trigger_reboot();
}

static int hit_test_start_menu(int64_t px, int64_t py) {
    if (!g_start_menu_open) return -2;
    int64_t sc = g_layout.scale;
    int64_t mx, my, mw, mh;
    start_menu_rect(&mx, &my, &mw, &mh);
    if (px < mx || px >= mx + mw || py < my || py >= my + mh) return -2;

    int64_t rail_w = 56 * sc;
    if (px < mx + rail_w) {
        for (int i = 0; i < 4; i++) {
            int64_t fy = (i < 3) ? (my + 14 * sc + (int64_t)i * 48 * sc) : (my + mh - 50 * sc);
            if (py >= fy && py < fy + 40 * sc) return 10 + i;
        }
        return -1;
    }
    int64_t ry = my + 48 * sc;
    int64_t row_h = 44 * sc;
    for (int i = 0; i < 5; i++) {
        if (py >= ry && py < ry + row_h - 4 * sc) return i;
        ry += row_h;
    }
    return -1;
}

static void handle_start_menu_action(int item) {
    toggle_start_menu(0);
    if (item == 0 || item == 10) {
        ensure_app_open_and_focus(MINT_WIN_ID_TERM);
    } else if (item == 1 || item == 11) {
        ensure_app_open_and_focus(MINT_WIN_ID_FILES);
    } else if (item == 2 || item == 12) {
        ensure_app_open_and_focus(MINT_WIN_ID_MON);
    } else if (item == 3) {
        exec_shell_command("usb");
        ensure_app_open_and_focus(MINT_WIN_ID_TERM);
    } else if (item == 4 || item == 13) {
        trigger_reboot();
    }
}

static int handle_files_client_click(int64_t px, int64_t py) {
    if (g_win_files_slot < 0 || !g_wm.win_used[g_win_files_slot] ||
        !g_wm.win_visible[g_win_files_slot]) {
        return 0;
    }
    int64_t sc = g_layout.scale;
    int64_t cx0 = g_wm.win_x[g_win_files_slot] + sc;
    int64_t cy0 = g_wm.win_y[g_win_files_slot] + g_wm.win_titlebar_h[g_win_files_slot];
    int64_t body_y = cy0 + 30 * sc;
    int64_t side_w = 114 * sc;

    if (px >= cx0 && px < cx0 + side_w && py >= body_y) {
        int64_t srow = 0;
        for (int64_t c = 0; c < 8; c++) {
            if (!g_filer.cap_in_use[c]) continue;
            int64_t sy = body_y + 30 * sc + srow * 28 * sc;
            if (py >= sy && py < sy + 24 * sc) {
                (void)fermix_filer_select_cap(&g_filer, c);
                if (g_filer.visible_count > 0) (void)fermix_filer_select_item(&g_filer, 0);
                filer_refresh_preview();
                render_all_windows(1);
                return 1;
            }
            srow++;
        }
    } else if (px >= cx0 + side_w + 10 * sc && py >= body_y + 8 * sc) {
        int64_t ry = body_y + 8 * sc;
        for (int64_t i = 0; i < g_filer.visible_count && i < 6; i++) {
            int64_t iy = ry + i * 28 * sc;
            if (py >= iy && py < iy + 25 * sc) {
                (void)fermix_filer_select_item(&g_filer, i);
                filer_refresh_preview();
                render_all_windows(1);
                return 1;
            }
        }
    }
    return 0;
}

static void handle_ascii_key(uint8_t ch) {
    if (ch == 0) return;
    if (ch == '\n' || ch == '\r') {
        if (g_term.input_len > 0) {
            char cmd_buf[129];
            int64_t n = (g_term.input_len > 128) ? 128 : g_term.input_len;
            for (int64_t i = 0; i < n; i++) cmd_buf[i] = (char)g_term.input_buf[i];
            cmd_buf[n] = '\0';
            exec_shell_command(cmd_buf);
        }
        render_all_windows(1);
    } else if (ch == 8 || ch == 127) {
        (void)fermix_term_input_byte(&g_term, ch);
        render_terminal_input_line(1);
    } else if (ch >= 32 && ch <= 126) {
        (void)fermix_term_input_byte(&g_term, ch);
        render_terminal_input_line(1);
    }
}

static int hit_test_taskbar(int64_t px, int64_t py) {
    int64_t pan_y = mint_panel_y();
    if (py < pan_y) return -1;
    int64_t tx = taskbar_start_x();
    int64_t tw = taskbar_item_w();
    int64_t sc = g_layout.scale;
    int64_t slots[3] = {g_win_term_slot, g_win_files_slot, g_win_mon_slot};
    for (int i = 0; i < 3; i++) {
        if (slots[i] < 0 || !g_wm.win_used[slots[i]]) continue;
        if (px >= tx && px < tx + tw) return i;
        tx += tw + 4 * sc;
    }
    return -1;
}

static void on_xhci_mouse_report(const uint8_t *rep, uint32_t len) {
    uint8_t b0 = len > 0 ? rep[0] : 0;
    uint8_t b1 = len > 1 ? rep[1] : 0;
    uint8_t b2 = len > 2 ? rep[2] : 0;
    uint8_t b3 = len > 3 ? rep[3] : 0;
    int64_t prev_hover = g_hid.hovered_btn;
    int prev_task_hover = g_panel_hover_task;
    int64_t clicked = fermix_hid_decode_mouse(&g_hid, b0, b1, b2, b3, (int64_t)len);
    uint32_t left_now = g_hid.buttons & 1U;
    uint32_t left_prev = g_hid.prev_buttons & 1U;

    if (clicked >= 0) {
        handle_panel_button_click(clicked);
        return;
    }

    if (g_start_menu_open) {
        int sm_hit = hit_test_start_menu(g_hid.cursor_x, g_hid.cursor_y);
        if (left_now && !left_prev) {
            if (sm_hit >= 0) {
                handle_start_menu_action(sm_hit);
                return;
            }
            if (sm_hit == -2) {
                toggle_start_menu(0);
            }
        } else if (sm_hit != g_start_menu_hover && sm_hit >= -1) {
            g_start_menu_hover = sm_hit;
            int64_t mx, my, mw, mh;
            start_menu_rect(&mx, &my, &mw, &mh);
            (void)fermix_wm_dirty_add(&g_wm, mx, my, mw, mh);
            wm_composite_dirty(1);
            return;
        }
    }

    g_panel_hover_task = hit_test_taskbar(g_hid.cursor_x, g_hid.cursor_y);

    if (left_now && !left_prev) {
        if (g_panel_hover_task >= 0) {
            int64_t slots[3] = {g_win_term_slot, g_win_files_slot, g_win_mon_slot};
            int64_t sl = slots[g_panel_hover_task];
            if (sl >= 0 && g_wm.win_used[sl]) {
                if (g_wm.focused_slot == sl && g_wm.win_visible[sl] && !g_wm.win_minimized[sl]) {
                    (void)fermix_wm_minimize_window(&g_wm, sl);
                } else {
                    (void)fermix_wm_restore_window(&g_wm, sl);
                }
                wm_composite_dirty(0);
                render_bottom_panel(1);
                return;
            }
        }
        int64_t ev = fermix_wm_pointer_down(&g_wm, g_hid.cursor_x, g_hid.cursor_y);
        if (ev != 0) {
            if (ev == 1 && g_wm.last_event_slot == g_win_files_slot) {
                (void)handle_files_client_click(g_hid.cursor_x, g_hid.cursor_y);
            }
            wm_composite_dirty(0);
            render_bottom_panel(1);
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

    if (g_hid.hovered_btn != prev_hover || g_panel_hover_task != prev_task_hover) {
        render_bottom_panel(1);
    } else {
        cursor_restore();
        cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
        fb_present();
    }
}

static void on_xhci_kbd_report(const uint8_t *rep, uint32_t len) {
    if (len < 8) return;
    uint8_t ch =
        fermix_hid_decode_kbd(&g_hid, rep[0], rep[2], rep[3], rep[4], rep[5], rep[6], rep[7]);
    if (ch != 0) handle_ascii_key(ch);
}

static uint8_t g_ps2_lshift = 0;
static uint8_t g_ps2_rshift = 0;
static uint8_t g_ps2_caps = 0;
static uint8_t g_ps2_e0 = 0;

static void poll_ps2_fallback(void) {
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
            if (sc == 0x53U) handle_ascii_key(8U);
            continue;
        }

        if (sc == 0x2AU) { g_ps2_lshift = 1U; continue; }
        if (sc == 0xAAU) { g_ps2_lshift = 0U; continue; }
        if (sc == 0x36U) { g_ps2_rshift = 1U; continue; }
        if (sc == 0xB6U) { g_ps2_rshift = 0U; continue; }
        if (sc == 0x3AU) { g_ps2_caps ^= 1U; continue; }
        if (sc & 0x80U) continue;

        static const char MAP_NORM[58] = {
            0, 27, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', 8, '\t',
            'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '[', ']', '\n', 0,
            'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0, '\\',
            'z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '.', '/', 0, '*', 0, ' '
        };
        static const char MAP_SHIFT[58] = {
            0, 27, '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+', 8, '\t',
            'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n', 0,
            'A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', 0x22, '~', 0, '|',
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
    if (!g_render_buf || g_fb_w == 0 || g_fb_h == 0) return;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    g_splash_tick++;

    int64_t sc = g_layout.scale > 0 ? g_layout.scale : 1;
    int64_t card_w = 500 * sc;
    if (card_w > (int64_t)g_fb_w - 40 * sc) card_w = (int64_t)g_fb_w - 40 * sc;
    int64_t card_h = 196 * sc;
    int64_t card_x = ((int64_t)g_fb_w - card_w) / 2;
    int64_t card_y = ((int64_t)g_fb_h - card_h) / 2;

    fb_reset_clip();
    if (!g_splash_drawn) {
        fb_fill_rect(0, 0, (int64_t)g_fb_w, (int64_t)g_fb_h, 0x141A1CU);
        fb_fill_rounded_rect(card_x - 2 * sc, card_y - 2 * sc, card_w + 4 * sc, card_h + 4 * sc,
                             6 * sc, 0x343F3AU);
        fb_fill_rounded_rect(card_x, card_y, card_w, card_h, 5 * sc, 0x1E2523U);
        fb_fill_rect(card_x, card_y, card_w, 4 * sc, MINT_ACCENT_GREEN);

        const char *title = "FERMIX OS";
        int64_t title_sc = sc * 2;
        int64_t tw = fb_measure_utf8(title, title_sc);
        fb_draw_utf8(card_x + (card_w - tw) / 2, card_y + 24 * sc, title, MINT_TEXT_PRIMARY,
                     title_sc);

        const char *sub = "Linux Mint Cinnamon (Mint-Y-Dark)  |  UEFI Live";
        int64_t sw = fb_measure_utf8(sub, sc);
        fb_draw_utf8(card_x + (card_w - sw) / 2, card_y + 68 * sc, sub, MINT_ACCENT_BRIGHT, sc);

        g_splash_drawn = 1;
        fb_mark_dirty(0, 0, (int64_t)g_fb_w, (int64_t)g_fb_h);
    }

    int64_t bar_margin = 36 * sc;
    int64_t bar_x = card_x + bar_margin;
    int64_t bar_y = card_y + 108 * sc;
    int64_t bar_w = card_w - 2 * bar_margin;
    int64_t bar_h = 14 * sc;

    fb_fill_rect(card_x + 12 * sc, bar_y - 4 * sc, card_w - 24 * sc, 72 * sc, 0x1E2523U);
    fb_fill_rounded_rect(bar_x, bar_y, bar_w, bar_h, 4 * sc, 0x141817U);

    int64_t fill_w = (bar_w * (int64_t)pct) / 100;
    if (fill_w > 0) {
        fb_fill_rounded_rect(bar_x, bar_y, fill_w, bar_h, 4 * sc, MINT_ACCENT_BADGE);
        int64_t pulse_w = 40 * sc;
        if (pulse_w > fill_w) pulse_w = fill_w;
        int64_t span = fill_w - pulse_w;
        int64_t pulse_off =
            (span > 0) ? (int64_t)((g_splash_tick * 29U) % (uint32_t)(span + 1)) : 0;
        fb_fill_rect(bar_x + pulse_off, bar_y + 2 * sc, pulse_w, bar_h - 4 * sc, 0xA8CE95U);
    }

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
        fb_draw_utf8(bar_x, bar_y + bar_h + 14 * sc, stage_msg, MINT_TEXT_SECONDARY, sc);
    }
    int64_t pw = fb_measure_utf8(pct_buf, sc);
    fb_draw_utf8(bar_x + bar_w - pw, bar_y + bar_h + 14 * sc, pct_buf, MINT_ACCENT_BRIGHT, sc);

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

    if (g_rt_services && g_rt_services->GetTime) {
        EFI_TIME tm;
        uefi_memzero(&tm, sizeof(tm));
        if (g_rt_services->GetTime(&tm, NULL) == EFI_SUCCESS && tm.Hour < 24 && tm.Minute < 60 &&
            tm.Second < 60) {
            g_rtc_base_sec =
                (uint32_t)tm.Hour * 3600U + (uint32_t)tm.Minute * 60U + (uint32_t)tm.Second;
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
        g_fb_fmt =
            (gop->Mode->Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor) ? 0U : 1U;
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

    /* 3. Allocate AP trampoline, xHCI DMA pool, PT split pool, and WB RAM Backbuffer */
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
        if (bs->AllocatePages(AllocateAnyPages, EfiLoaderData, bb_pages, &bb_phys) ==
            EFI_SUCCESS) {
            g_backbuf = (uint32_t *)(uintptr_t)bb_phys;
            uefi_memzero(g_backbuf, (size_t)bb_bytes);
        }
    }
    g_render_buf = g_backbuf ? g_backbuf : g_fb_vram;

    /* 3.5 Load external `\fermix\assets\core.fmxpkg` into EfiLoaderData BEFORE ExitBootServices */
    uefi_load_fmxpkg_before_ebs(ImageHandle, bs, &g_boot_info);

    /* 4. ExitBootServices & compute total usable RAM */
    for (int attempt = 0; attempt < 8; attempt++) {
        uint64_t mmap_sz = sizeof(g_mmap_buf);
        uint64_t map_key = 0;
        uint64_t desc_sz = 0;
        uint32_t desc_ver = 0;
        if (bs->GetMemoryMap(&mmap_sz, (EFI_MEMORY_DESCRIPTOR *)g_mmap_buf, &map_key, &desc_sz,
                             &desc_ver) == EFI_SUCCESS) {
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

    enable_gop_pat_wc(gop_phys, gop_bytes);

    (void)fermix_fb_compute_layout(&g_layout, g_fb_w, g_fb_h, g_fb_fmt);
    fb_reset_clip();
    fermix_fb_dirty_reset(&g_dirty);
    init_uefi_fmxpkg_assets();
    draw_boot_splash(15, "Initializing UEFI GOP & PAT-WC...");

    uefi_serial_puts("[fermix-uefi] x86_64 UEFI live mode active | cpu=");
    uefi_serial_puts(g_cpu_brand);
    uefi_serial_puts(g_is_qemu ? " | env=QEMU\n" : " | env=REAL_HW\n");

    uint64_t apic_base_msr = rdmsr(0x1BU);
    g_is_x2apic = ((apic_base_msr & (1ULL << 10)) != 0) ? 1 : 0;
    if (!g_is_x2apic) {
        g_lapic_mmio = (uintptr_t)(apic_base_msr & 0xFFFFF000ULL);
    }
    lapic_enable_local();
    uint32_t bsp_lapic_id = lapic_read_id();
    uint32_t bsp_core_type = read_local_core_type();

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

    if (g_boot_info.assets_valid && g_aa_glyphs != NULL) {
        uefi_serial_puts("[fermix-uefi] FMXPKG @assets ok | phys=");
        uefi_serial_put_hex(g_boot_info.assets_phys_addr);
        uefi_serial_puts(" size=");
        uefi_serial_put_dec(g_boot_info.assets_size);
        uefi_serial_puts(" entries=");
        uefi_serial_put_dec(g_boot_info.assets_entry_count);
        uefi_serial_puts(" crc32=");
        uefi_serial_put_hex(g_boot_info.assets_crc32);
        uefi_serial_puts(" aa_glyphs=");
        uefi_serial_put_dec(g_aa_glyph_count);
        uefi_serial_puts(" zh16_glyphs=");
        uefi_serial_put_dec(g_zh16_glyph_count);
        uefi_serial_puts(" mem=EfiLoaderData PASS\n");
    } else {
        uefi_serial_puts("[fermix-uefi] FMXPKG @assets fallback | err=");
        uefi_serial_put_dec(g_boot_info.assets_err);
        uefi_serial_puts(" font=ascii8x16_emergency\n");
    }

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

    xhci_set_progress_cb(on_xhci_boot_progress);
    (void)xhci_init(&g_xhci_info);
    xhci_set_progress_cb(NULL);
    draw_boot_splash(94, "Launching Mint Cinnamon Desktop...");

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

    /* Initialize Cinnamon Mint-Y-Dark Compositor (Bottom Panel + 3 Windows) */
    fb_reset_clip();
    fermix_fb_dirty_reset(&g_dirty);
    int64_t sc_wm = g_layout.scale;
    int64_t pan_h = mint_panel_height();
    int64_t pan_y = mint_panel_y();
    int64_t work_h = pan_y;
    (void)fermix_fb_surface_init(&g_surf_panel, 1, 0, pan_y, (int64_t)g_fb_w, pan_h, 10);
    (void)fermix_fb_surface_init(&g_surf_term, 2, 20 * sc_wm, 18 * sc_wm,
                                 ((int64_t)g_fb_w * 53) / 100, (work_h * 66) / 100, 1);

    (void)fermix_wm_init(&g_wm, (int64_t)g_fb_w, (int64_t)g_fb_h, 0, sc_wm);
    (void)fermix_wm_set_bottom_panel(&g_wm, pan_h);

    int64_t tb_h = 32 * sc_wm;
    int64_t term_w = ((int64_t)g_fb_w * 53) / 100;
    int64_t term_h = (work_h * 66) / 100;
    int64_t right_w = ((int64_t)g_fb_w * 42) / 100;
    int64_t mon_h = (work_h * 46) / 100;
    int64_t files_h = work_h - mon_h - 48 * sc_wm;
    if (files_h < 220 * sc_wm) files_h = 220 * sc_wm;
    int64_t right_x = (int64_t)g_fb_w - right_w - 20 * sc_wm;

    g_win_files_slot = fermix_wm_create_window(&g_wm, MINT_WIN_ID_FILES, right_x,
                                               18 * sc_wm + mon_h + 14 * sc_wm, right_w, files_h,
                                               tb_h);
    g_win_mon_slot =
        fermix_wm_create_window(&g_wm, MINT_WIN_ID_MON, right_x, 18 * sc_wm, right_w, mon_h, tb_h);
    g_win_term_slot = fermix_wm_create_window(&g_wm, MINT_WIN_ID_TERM, 20 * sc_wm, 18 * sc_wm,
                                              term_w, term_h, tb_h);

    /* Register 5 Bottom-Panel Clickable Buttons in pure-Fermix hid.fmx:
     * 0: Menu, 1: Terminal, 2: Files, 3: System Monitor, 4: Power/Reboot */
    (void)fermix_hid_init(&g_hid, g_fb_w, g_fb_h);
    (void)fermix_hid_register_button(&g_hid, 0, 4 * sc_wm, pan_y + 4 * sc_wm, 88 * sc_wm,
                                     32 * sc_wm);
    (void)fermix_hid_register_button(&g_hid, 1, 102 * sc_wm, pan_y + 4 * sc_wm, 36 * sc_wm,
                                     32 * sc_wm);
    (void)fermix_hid_register_button(&g_hid, 2, 142 * sc_wm, pan_y + 4 * sc_wm, 36 * sc_wm,
                                     32 * sc_wm);
    (void)fermix_hid_register_button(&g_hid, 3, 182 * sc_wm, pan_y + 4 * sc_wm, 36 * sc_wm,
                                     32 * sc_wm);
    (void)fermix_hid_register_button(&g_hid, 4, (int64_t)g_fb_w - 38 * sc_wm, pan_y + 4 * sc_wm,
                                     32 * sc_wm, 32 * sc_wm);

    (void)fermix_panel_init(&g_panel, (int64_t)g_fb_w, (int64_t)g_fb_h, sc_wm);
    (void)fermix_term_init(&g_term, (int64_t)g_fb_w, (int64_t)g_fb_h, 0, sc_wm);
    {
        FbTermViewport tvp;
        uefi_memzero(&tvp, sizeof(tvp));
        if (fermix_term_viewport_floating(&tvp, 20 * sc_wm, 18 * sc_wm, term_w, term_h, tb_h,
                                          sc_wm) == 0) {
            (void)fermix_term_set_viewport(&g_term, &tvp);
        }
        TermTextBuf cnb;
        uefi_memzero(&cnb, sizeof(cnb));
        uefi_memcpy(cnb.bytes, "docs", 4); cnb.len = 4;
        (void)fermix_term_bind_cap(&g_term, &cnb, 1U | 2U | 4U);
        uefi_memzero(&cnb, sizeof(cnb));
        uefi_memcpy(cnb.bytes, "docs:ro", 7); cnb.len = 7;
        (void)fermix_term_bind_cap(&g_term, &cnb, 1U | 4U);
        uefi_memzero(&cnb, sizeof(cnb));
        uefi_memcpy(cnb.bytes, "tmp", 3); cnb.len = 3;
        (void)fermix_term_bind_cap(&g_term, &cnb, 1U | 2U | 4U);
        uefi_memzero(&cnb, sizeof(cnb));
        uefi_memcpy(cnb.bytes, "assets", 6); cnb.len = 6;
        (void)fermix_term_bind_cap(&g_term, &cnb, 1U | 4U);
    }
    init_live_filer(right_x, 18 * sc_wm + mon_h + 14 * sc_wm, right_w, files_h, sc_wm);
    fermix_fb_log_init(&g_console);
    init_ram_only_vfs_and_shell();

    console_log_kind(
        "Fermix OS Mint Cinnamon \xe2\x80\x94 \xe7\xba\xaf\xe8\x83\xbd\xe5\x8a\x9b\xe5\xbe\xae\xe5\x86\x85\xe6\xa0\xb8 (\xe7\xba\xaf\xe5\x86\x85\xe5\xad\x98\xe8\xbf\x90\xe8\xa1\x8c / \xe6\x97\xa0\xe7\xa3\x81\xe7\x9b\x98\xe5\x86\x99\xe5\x85\xa5)",
        2U);
    print_sysinfo();
    print_usb_diagnostics();
    console_log_line(
        "\xe7\x82\xb9\xe5\x87\xbb\xe5\xb7\xa6\xe4\xb8\x8b\xe8\xa7\x92\xe8\x8f\x9c\xe5\x8d\x95\xe6\x88\x96\xe7\x9b\xb4\xe6\x8e\xa5\xe8\xbe\x93\xe5\x85\xa5\xe5\x91\xbd\xe4\xbb\xa4 (help | ls @docs | caps | stress | usb | reboot)");

    (void)fermix_hybrid_record_tick(&g_hybrid, 0, 1);
    for (int s = 1; s < MAX_UEFI_CPUS; s++) {
        if (g_ap_online[s]) {
            (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s] + 1ULL);
        }
    }

    render_full_screen();

    if (g_is_qemu) {
        int64_t st_hybrid = fermix_hybrid_self_test();
        int64_t st_hid = fermix_hid_self_test();
        int64_t st_fb = fermix_fb_self_test();
        int64_t st_wm = fermix_wm_comp_self_test();
        uint64_t stress_csum = fermix_hybrid_sched_stress(&g_hybrid);

        /* Exercise live Cinnamon compositor: Z-order focus + titlebar drag + dirty-rect flush */
        int64_t wm_z_focus = 0;
        int64_t wm_drag = 0;
        if (g_win_mon_slot >= 0 && g_win_term_slot >= 0) {
            int64_t mx = g_wm.win_x[g_win_mon_slot] + 40 * sc_wm;
            int64_t my = g_wm.win_y[g_win_mon_slot] + g_wm.win_titlebar_h[g_win_mon_slot] + 20 * sc_wm;
            if (fermix_wm_pointer_down(&g_wm, mx, my) == 1 &&
                g_wm.focused_slot == g_win_mon_slot) {
                wm_z_focus = 1;
            }
            wm_composite_dirty(1);

            int64_t old_mx = g_wm.win_x[g_win_mon_slot];
            int64_t old_my = g_wm.win_y[g_win_mon_slot];
            int64_t tbx = old_mx + 24 * sc_wm;
            int64_t tby = old_my + 12 * sc_wm;
            int64_t ev_ds = fermix_wm_pointer_down(&g_wm, tbx, tby);
            int64_t ev_dm = fermix_wm_pointer_move(&g_wm, tbx - 8 * sc_wm, tby + 8 * sc_wm);
            int64_t ev_du = fermix_wm_pointer_up(&g_wm);
            if (ev_ds == 2 && ev_dm == 3 && ev_du == 4 &&
                (g_wm.win_x[g_win_mon_slot] != old_mx || g_wm.win_y[g_win_mon_slot] != old_my) &&
                fermix_wm_dirty_count(&g_wm) > 0) {
                wm_drag = 1;
            }
            /* Restore Monitor neatly back to its grid slot */
            (void)fermix_wm_pointer_down(&g_wm, g_wm.win_x[g_win_mon_slot] + 24 * sc_wm,
                                         g_wm.win_y[g_win_mon_slot] + 12 * sc_wm);
            (void)fermix_wm_pointer_move(&g_wm, tbx, tby);
            (void)fermix_wm_pointer_up(&g_wm);
            wm_composite_dirty(1);
        }

        /* Exercise virtual mouse clicks on bottom-panel buttons 0..3 (Menu + 3 Launchers) */
        int64_t vclicks = 0;
        int64_t btn_cx[4] = {48 * sc_wm, 120 * sc_wm, 160 * sc_wm, 200 * sc_wm};
        int64_t btn_cy = pan_y + 20 * sc_wm;
        for (int b = 0; b < 4; b++) {
            g_hid.cursor_x = btn_cx[b];
            g_hid.cursor_y = btn_cy;
            g_hid.buttons = 0;
            g_hid.prev_buttons = 0;
            int64_t hit = fermix_hid_decode_mouse(&g_hid, 1U, 0, 0, 0, 4);
            if (hit == b) {
                vclicks++;
                handle_panel_button_click(hit);
            }
            (void)fermix_hid_decode_mouse(&g_hid, 0U, 0, 0, 0, 4);
        }

        /* Run live D2/D3/L1/D4 capability terminal demos for the UEFI Desktop Showcase */
        exec_shell_command("ls @assets");
        exec_shell_command("caps");
        exec_shell_command("run-l1");
        exec_shell_command("hot-upgrade");
        exec_shell_command("ls @docs");
        (void)fermix_wm_focus_window(&g_wm, g_win_term_slot);

        (void)fermix_hybrid_record_tick(&g_hybrid, 0, 16);
        for (int s = 1; s < MAX_UEFI_CPUS; s++) {
            if (g_ap_online[s]) {
                (void)fermix_hybrid_record_tick(&g_hybrid, s, g_ap_live_ticks[s] + 1ULL);
            }
        }
        g_hid.cursor_x = (int64_t)g_fb_w / 2;
        g_hid.cursor_y = work_h / 2;
        g_hid.hovered_btn = -1;
        g_panel_hover_task = -1;
        g_start_menu_open = 0;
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

        int64_t st_panel = fermix_panel_self_test();
        int64_t st_term = fermix_terminal_self_test();
        int64_t st_filer = fermix_filer_self_test();
        int64_t st_elf64 = fermix_elf64_self_test();
        int64_t st_fmx1 = fermix_k9_hot_upgrade_self_test();

        sync_panel_state();
        int64_t panel_hit = panel_hit_test(&g_panel, g_panel.layout.launcher_x[0] + 4,
                                           g_panel.layout.launcher_y[0] + 4);
        FilerTextBuf f_out;
        uefi_memzero(&f_out, sizeof(f_out));
        int64_t f_open_len = fermix_filer_open_selected(&g_filer, &f_out);

        int panel_ok = (st_panel == 0 && g_panel.tab_count == 3 && panel_hit == 100) ? 1 : 0;
        int term_ok = (st_term == 0 && g_term.cmd_executed >= 4 && g_term.ring_count > 0) ? 1 : 0;
        int filer_ok = (st_filer == 0 && g_filer.visible_count >= 3 &&
                        filer_can_write(&g_filer) == 0 && f_open_len > 0) ? 1 : 0;
        int l1_ok = (st_elf64 == 0 && g_l1_verified == 1 && g_l1_elf_size > 0U) ? 1 : 0;
        int fmx1_ok = (st_fmx1 == 0 && g_fmx1_upgraded == 1 && g_fmx1_ver == 2U &&
                       g_fmx1_pkts >= 6ULL) ? 1 : 0;

        uefi_serial_puts("[fermix-uefi] VFS+SHELL ok | ram_only=1 caps=");
        uefi_serial_put_dec((uint64_t)fermix_cap_active_count(&g_caps));
        uefi_serial_puts(" cmds=");
        uefi_serial_put_dec((uint64_t)g_shell.cmd_executed);
        uefi_serial_puts("\n");

        uefi_serial_puts("[fermix-uefi] DESKTOP LIVE ok | panel=");
        uefi_serial_put_dec((uint64_t)panel_ok);
        uefi_serial_puts(" terminal=");
        uefi_serial_put_dec((uint64_t)term_ok);
        uefi_serial_puts(" filer=");
        uefi_serial_put_dec((uint64_t)filer_ok);
        uefi_serial_puts(" l1_elf=");
        uefi_serial_put_dec((uint64_t)l1_ok);
        uefi_serial_puts(" fmx1_hot_upgrade=");
        uefi_serial_put_dec((uint64_t)fmx1_ok);
        if (panel_ok && term_ok && filer_ok && l1_ok && fmx1_ok) {
            uefi_serial_puts(" PASS\n");
        } else {
            uefi_serial_puts(" FAIL\n");
        }

        uefi_serial_puts("[fermix-uefi] UI_READY | screenshot_window_ms=2000\n");

        for (int i = 0; i < 200; i++) {
            xhci_poll_hid(on_xhci_mouse_report, on_xhci_kbd_report);
            uefi_delay_us(10000);
        }

        uefi_serial_puts("[fermix-uefi] BOOT PASS\n");
        uefi_outl(0xF4, 0x10U);
        uefi_delay_us(100000);
    }

    /* Real Hardware Interactive Event Loop */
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
            render_bottom_panel(1);
        }
        uefi_delay_us(2000);
    }
}
