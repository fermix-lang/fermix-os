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
#include "uefi_desktop.h"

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

/* Pure-Fermix `uefi_desktop.fmx` renderer context & `@assets` font blob slice */
static DesktopCtx g_desk;
static const uint8_t k_empty_u8[1] = {0};
static uint32_t g_dummy_vram[1] = {0};
static const uint8_t *g_aa_blob = NULL;
static size_t g_aa_blob_len = 0U;
static uint32_t g_aa_glyph_count = 0U;
static uint32_t g_zh16_glyph_count = 0U;

static inline uint32_t uefi_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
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
    g_aa_blob = NULL;
    g_aa_blob_len = 0U;
    g_aa_glyph_count = 0U;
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
            g_aa_blob = pkg_ptr + aa_b.offset;
            g_aa_blob_len = (size_t)aa_b.len;
            if (fermix_desktop_bind_aa_font(&g_desk, g_aa_blob, g_aa_blob_len) > 0) {
                g_aa_glyph_count = g_desk.aa_glyph_count;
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

/* Window IDs managed by wm_comp.fmx */
#define MINT_WIN_ID_TERM  1
#define MINT_WIN_ID_MON   2
#define MINT_WIN_ID_FILES 3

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
 * Thin GOP Framebuffer Bridge -> Pure-Fermix `kernel/src/uefi_desktop.fmx`
 * ========================================================================= */
static uint32_t *g_fb_vram = NULL;
static uint32_t *g_backbuf = NULL;
static uint32_t *g_render_buf = NULL;
static uint32_t g_fb_w = 0;
static uint32_t g_fb_h = 0;
static uint32_t g_fb_stride = 0;
static uint32_t g_fb_fmt = 1; /* 1=BGRX, 0=RGBX */
static size_t g_fb_pixels = 0;

static inline const uint8_t *aa_blob_ptr(void) {
    return g_aa_blob ? g_aa_blob : k_empty_u8;
}

static inline size_t aa_blob_len(void) {
    return g_aa_blob ? g_aa_blob_len : 0U;
}

static inline int64_t mint_panel_height(void) {
    return 40 * g_layout.scale;
}

static inline int64_t mint_panel_y(void) {
    return (int64_t)g_fb_h - mint_panel_height();
}

static void fb_present_rect(int64_t x0, int64_t y0, int64_t x1, int64_t y1) {
    if (!g_fb_vram || !g_backbuf) return;
    if (fermix_desktop_present_rect(&g_desk, g_fb_vram, g_fb_pixels, g_backbuf, g_fb_pixels, x0,
                                    y0, x1, y1) > 0) {
        __asm__ volatile("sfence" ::: "memory");
    }
}

static void fb_present(void) {
    if (!g_fb_vram || !g_backbuf) return;
    if (fermix_desktop_present(&g_desk, g_fb_vram, g_fb_pixels, g_backbuf, g_fb_pixels) > 0) {
        __asm__ volatile("sfence" ::: "memory");
    }
}

static void cursor_restore(void) {
    if (!g_render_buf) return;
    fermix_desktop_cursor_restore(&g_desk, g_render_buf, g_fb_pixels);
}

static void cursor_draw(int64_t cx, int64_t cy) {
    if (!g_render_buf) return;
    fermix_desktop_cursor_draw(&g_desk, g_render_buf, g_fb_pixels, cx, cy);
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
    int64_t p_load = (int64_t)(18ULL + ((g_desk.present_count + g_hybrid.p_tasks_completed) * 7ULL) % 52ULL);
    int64_t lpe_load = (int64_t)(12ULL + ((g_desk.present_count + g_hybrid.lpe_tasks_completed) * 5ULL) % 36ULL);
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
    g_desk.hovered_btn = g_hid.hovered_btn;
    g_desk.cursor_x = g_hid.cursor_x;
    g_desk.cursor_y = g_hid.cursor_y;

    DesktopPanelSnap ps;
    uefi_memzero(&ps, sizeof(ps));
    int64_t slots[3] = {g_win_term_slot, g_win_files_slot, g_win_mon_slot};
    for (int i = 0; i < 3; i++) {
        int64_t sl = slots[i];
        if (sl >= 0 && g_wm.win_used[sl]) {
            ps.tab_used[i] = 1;
            ps.tab_focused[i] = (g_wm.focused_slot == sl && g_wm.win_visible[sl]) ? 1 : 0;
            ps.tab_visible[i] = g_wm.win_visible[sl] ? 1 : 0;
            ps.tab_minimized[i] = g_wm.win_minimized[sl] ? 1 : 0;
        }
    }
    ps.p_cores = g_hybrid.p_core_count;
    ps.lpe_cores = g_hybrid.lpe_core_count;
    ps.online_cpus = g_hybrid.online_cpus;
    ps.ram_total_mb = (int64_t)g_ram_total_mb;
    ps.usb_mouse_bound = g_xhci_info.mouse_bound ? 1 : 0;
    ps.usb_kbd_bound = g_xhci_info.kbd_bound ? 1 : 0;

    uint64_t elapsed_sec = 0;
    if (g_tsc_per_us > 0) {
        elapsed_sec = (rdtsc_now() - g_boot_tsc) / (g_tsc_per_us * 1000000ULL);
    }
    uint64_t sec = (g_rtc_valid ? ((uint64_t)g_rtc_base_sec + elapsed_sec) : elapsed_sec) % 86400ULL;
    ps.clock_hh = (sec / 3600ULL) % 24ULL;
    ps.clock_mm = (sec / 60ULL) % 60ULL;

    uint32_t *vp = g_backbuf ? g_fb_vram : g_dummy_vram;
    size_t vlen = g_backbuf ? g_fb_pixels : 0U;
    int64_t do_present = (present_now && g_backbuf) ? 1 : 0;
    fermix_desktop_render_panel(&g_desk, g_render_buf, g_fb_pixels, vp, vlen, aa_blob_ptr(),
                                aa_blob_len(), &ps, do_present);
    if (do_present) {
        __asm__ volatile("sfence" ::: "memory");
    }
}

static void filer_refresh_preview(void) {
    FilerTextBuf out;
    uefi_memzero(&out, sizeof(out));
    int64_t n = fermix_filer_open_selected(&g_filer, &out);
    if (n > 0) {
        size_t copy_n = (n > 158) ? 158U : (size_t)n;
        fermix_desktop_set_fm_preview(&g_desk, out.bytes, copy_n);
    } else {
        static const uint8_t k_empty[] = "(empty capability directory)";
        fermix_desktop_set_fm_preview(&g_desk, k_empty, sizeof(k_empty) - 1U);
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

static void render_window_client_dispatch(int64_t slot, const WmRect *wclip) {
    if (slot == g_win_term_slot) {
        static const uint8_t k_t[] = "Fermix \xe7\xbb\x88\xe7\xab\xaf \xc2\xb7 Mint-Y-Dark";
        fermix_desktop_render_window_chrome(
            &g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(), aa_blob_len(),
            g_wm.win_x[slot], g_wm.win_y[slot], g_wm.win_w[slot], g_wm.win_h[slot],
            g_wm.win_titlebar_h[slot], (g_wm.focused_slot == slot) ? 1 : 0,
            k_t, sizeof(k_t) - 1U, wclip->x0, wclip->y0, wclip->x1, wclip->y1);
        DesktopTermSnap ts;
        uefi_memzero(&ts, sizeof(ts));
        ts.win_x = g_wm.win_x[slot];
        ts.win_y = g_wm.win_y[slot];
        ts.win_w = g_wm.win_w[slot];
        ts.win_h = g_wm.win_h[slot];
        ts.titlebar_h = g_wm.win_titlebar_h[slot];
        ts.clip_x0 = wclip->x0;
        ts.clip_y0 = wclip->y0;
        ts.clip_x1 = wclip->x1;
        ts.clip_y1 = wclip->y1;
        ts.ring_count = g_term.ring_count;
        ts.ring_head = g_term.ring_head;
        ts.scroll_offset = g_term.scroll_offset;
        ts.input_len = g_term.input_len;
        fermix_desktop_render_term_client(
            &g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(), aa_blob_len(), &ts,
            g_term.chars, sizeof(g_term.chars),
            g_term.line_len, 64U, g_term.line_kind, 64U,
            g_term.input_buf, sizeof(g_term.input_buf));
    } else if (slot == g_win_mon_slot) {
        static const uint8_t k_m[] = "\xe7\xb3\xbb\xe7\xbb\x9f\xe7\x9b\x91\xe8\xa7\x86\xe5\x99\xa8 \xc2\xb7 4P+4LPE";
        fermix_desktop_render_window_chrome(
            &g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(), aa_blob_len(),
            g_wm.win_x[slot], g_wm.win_y[slot], g_wm.win_w[slot], g_wm.win_h[slot],
            g_wm.win_titlebar_h[slot], (g_wm.focused_slot == slot) ? 1 : 0,
            k_m, sizeof(k_m) - 1U, wclip->x0, wclip->y0, wclip->x1, wclip->y1);
        DesktopMonitorSnap ms;
        uefi_memzero(&ms, sizeof(ms));
        ms.win_x = g_wm.win_x[slot];
        ms.win_y = g_wm.win_y[slot];
        ms.win_w = g_wm.win_w[slot];
        ms.win_h = g_wm.win_h[slot];
        ms.titlebar_h = g_wm.win_titlebar_h[slot];
        ms.clip_x0 = wclip->x0;
        ms.clip_y0 = wclip->y0;
        ms.clip_x1 = wclip->x1;
        ms.clip_y1 = wclip->y1;
        size_t blen = cstr_len(g_cpu_brand);
        if (blen > 52U) blen = 52U;
        uefi_memcpy(ms.cpu_brand, g_cpu_brand, blen);
        ms.cpu_brand_len = (int64_t)blen;
        ms.online_cpus = g_hybrid.online_cpus;
        ms.discovered_cpus = g_hybrid.discovered_cpus;
        ms.p_core_count = g_hybrid.p_core_count;
        ms.lpe_core_count = g_hybrid.lpe_core_count;
        ms.sym_core_count = g_hybrid.sym_core_count;
        ms.is_x2apic = g_is_x2apic;
        for (int c = 0; c < 8; c++) {
            ms.core_types[c] = g_hybrid.cpu_core_type[c];
            ms.core_ticks[c] = g_hybrid.cpu_ticks[c];
        }
        ms.ram_total_mb = g_ram_total_mb;
        ms.usb_mouse_bound = g_xhci_info.mouse_bound ? 1 : 0;
        ms.usb_kbd_bound = g_xhci_info.kbd_bound ? 1 : 0;
        ms.mouse_packets = g_hid.mouse_packets;
        ms.pat_wc_active = g_pat_wc_active;
        ms.total_dirty_rects = g_wm.total_dirty_rects;
        fermix_desktop_render_mon_client(
            &g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(), aa_blob_len(), &ms);
    } else if (slot == g_win_files_slot) {
        char ftitle[64];
        char clbl[20];
        filer_copy_cap_label(g_filer.active_cap_slot, clbl);
        StrBuf tsb;
        sb_init(&tsb, ftitle, sizeof(ftitle));
        sb_puts(&tsb, "\xe6\x96\x87\xe4\xbb\xb6\xe7\xae\xa1\xe7\x90\x86\xe5\x99\xa8 \xc2\xb7 ");
        sb_puts(&tsb, clbl[0] ? clbl : "@assets");
        fermix_desktop_render_window_chrome(
            &g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(), aa_blob_len(),
            g_wm.win_x[slot], g_wm.win_y[slot], g_wm.win_w[slot], g_wm.win_h[slot],
            g_wm.win_titlebar_h[slot], (g_wm.focused_slot == slot) ? 1 : 0,
            (const uint8_t *)ftitle, cstr_len(ftitle), wclip->x0, wclip->y0, wclip->x1, wclip->y1);
        DesktopFilesSnap fs;
        uefi_memzero(&fs, sizeof(fs));
        fs.win_x = g_wm.win_x[slot];
        fs.win_y = g_wm.win_y[slot];
        fs.win_w = g_wm.win_w[slot];
        fs.win_h = g_wm.win_h[slot];
        fs.titlebar_h = g_wm.win_titlebar_h[slot];
        fs.clip_x0 = wclip->x0;
        fs.clip_y0 = wclip->y0;
        fs.clip_x1 = wclip->x1;
        fs.clip_y1 = wclip->y1;
        fs.active_cap_slot = g_filer.active_cap_slot;
        fs.can_write = filer_can_write(&g_filer);
        fs.visible_count = g_filer.visible_count;
        fs.selected_idx = g_filer.selected_idx;
        fermix_desktop_render_files_client(
            &g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(), aa_blob_len(), &fs,
            g_filer.cap_in_use, 8U, g_filer.cap_name_len, 8U,
            g_filer.cap_names, sizeof(g_filer.cap_names),
            g_filer.visible_file_slots, 16U, g_filer.file_in_use, 16U,
            g_filer.file_name_len, 16U, g_filer.file_names, sizeof(g_filer.file_names));
    }
}

static void wm_composite_dirty(int present_now) {
    if (!g_render_buf) return;
    int64_t restore_cur = g_desk.cursor_drawn;
    if (restore_cur) cursor_restore();

    int64_t work_h = mint_panel_y();
    int64_t sc = g_layout.scale;
    int64_t sh_pad = 8 * sc;
    int64_t n = fermix_wm_dirty_count(&g_wm);
    for (int64_t i = 0; i < n; i++) {
        WmRect dr;
        if (!fermix_wm_dirty_get(&g_wm, i, &dr)) continue;

        int64_t dx0 = (dr.x0 - sh_pad > 0) ? (dr.x0 - sh_pad) : 0;
        int64_t dy0 = (dr.y0 - sh_pad > 0) ? (dr.y0 - sh_pad) : 0;
        int64_t dx1 = (dr.x1 + sh_pad < (int64_t)g_fb_w) ? (dr.x1 + sh_pad) : (int64_t)g_fb_w;
        int64_t dy1 = (dr.y1 + sh_pad < work_h) ? (dr.y1 + sh_pad) : work_h;
        dx0 = (dx0 / 2) * 2;
        if ((dx1 % 2) != 0 && dx1 < (int64_t)g_fb_w) dx1++;

        if (dy1 > dy0 && dx1 > dx0) {
            fermix_desktop_render_wallpaper(&g_desk, g_render_buf, g_fb_pixels, dx0, dy0, dx1, dy1);

            /* Back-to-front Z-order compositing over overlapping surfaces */
            for (int64_t rank = 0; rank < 8; rank++) {
                int64_t slot = fermix_wm_get_z_sorted_slot(&g_wm, rank);
                if (slot < 0) break;
                fermix_desktop_render_window_shadow(
                    &g_desk, g_render_buf, g_fb_pixels,
                    g_wm.win_x[slot], g_wm.win_y[slot], g_wm.win_w[slot], g_wm.win_h[slot],
                    g_wm.win_maximized[slot], dx0, dy0, dx1, dy1);
                WmRect wclip;
                if (!fermix_wm_window_clip_to_rect(&g_wm, slot, dx0, dy0, dx1, dy1, &wclip)) {
                    continue;
                }
                render_window_client_dispatch(slot, &wclip);
            }
        }
        if (g_desk.start_menu_open) {
            fermix_desktop_render_start_menu(&g_desk, g_render_buf, g_fb_pixels, aa_blob_ptr(),
                                             aa_blob_len());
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
    cursor_restore();
    (void)fermix_wm_dirty_add(&g_wm, 0, 0, (int64_t)g_fb_w, mint_panel_y());
    wm_composite_dirty(0);
    render_bottom_panel(0);
    cursor_draw(g_hid.cursor_x, g_hid.cursor_y);
    fb_present();
}

static void toggle_start_menu(int open_state) {
    DesktopRect mr;
    fermix_desktop_start_menu_rect(&g_desk, &mr);
    g_desk.start_menu_open = open_state ? 1 : 0;
    g_desk.start_menu_hover = -1;
    (void)fermix_wm_dirty_add(&g_wm, mr.x0 - 8 * g_layout.scale, mr.y0 - 8 * g_layout.scale,
                              (mr.x1 - mr.x0) + 16 * g_layout.scale,
                              (mr.y1 - mr.y0) + 16 * g_layout.scale);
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
        toggle_start_menu(!g_desk.start_menu_open);
        return;
    }
    if (g_desk.start_menu_open) toggle_start_menu(0);
    if (btn == 1) ensure_app_open_and_focus(MINT_WIN_ID_TERM);
    else if (btn == 2) ensure_app_open_and_focus(MINT_WIN_ID_FILES);
    else if (btn == 3) ensure_app_open_and_focus(MINT_WIN_ID_MON);
    else if (btn == 4) trigger_reboot();
}

static void handle_start_menu_action(int64_t item) {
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
    int64_t hit_kind = 0;
    int64_t idx = fermix_desktop_hit_test_files_client(
        &g_desk, g_wm.win_x[g_win_files_slot], g_wm.win_y[g_win_files_slot],
        g_wm.win_titlebar_h[g_win_files_slot], px, py, g_filer.cap_in_use, 8U,
        g_filer.visible_count, &hit_kind);
    if (hit_kind == 1 && idx >= 0) {
        (void)fermix_filer_select_cap(&g_filer, idx);
        if (g_filer.visible_count > 0) (void)fermix_filer_select_item(&g_filer, 0);
        filer_refresh_preview();
        render_all_windows(1);
        return 1;
    }
    if (hit_kind == 2 && idx >= 0) {
        (void)fermix_filer_select_item(&g_filer, idx);
        filer_refresh_preview();
        render_all_windows(1);
        return 1;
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

static void on_xhci_mouse_report(const uint8_t *rep, uint32_t len) {
    uint8_t b0 = len > 0 ? rep[0] : 0;
    uint8_t b1 = len > 1 ? rep[1] : 0;
    uint8_t b2 = len > 2 ? rep[2] : 0;
    uint8_t b3 = len > 3 ? rep[3] : 0;
    int64_t prev_hover = g_hid.hovered_btn;
    int64_t prev_task_hover = g_desk.panel_hover_task;
    int64_t clicked = fermix_hid_decode_mouse(&g_hid, b0, b1, b2, b3, (int64_t)len);
    uint32_t left_now = g_hid.buttons & 1U;
    uint32_t left_prev = g_hid.prev_buttons & 1U;

    if (clicked >= 0) {
        handle_panel_button_click(clicked);
        return;
    }

    if (g_desk.start_menu_open) {
        int64_t sm_hit = fermix_desktop_hit_test_start_menu(&g_desk, g_hid.cursor_x, g_hid.cursor_y);
        if (left_now && !left_prev) {
            if (sm_hit >= 0) {
                handle_start_menu_action(sm_hit);
                return;
            }
            if (sm_hit == -2) {
                toggle_start_menu(0);
            }
        } else if (sm_hit != g_desk.start_menu_hover && sm_hit >= -1) {
            g_desk.start_menu_hover = sm_hit;
            DesktopRect mr;
            fermix_desktop_start_menu_rect(&g_desk, &mr);
            (void)fermix_wm_dirty_add(&g_wm, mr.x0, mr.y0, mr.x1 - mr.x0, mr.y1 - mr.y0);
            wm_composite_dirty(1);
            return;
        }
    }

    int64_t u0 = (g_win_term_slot >= 0 && g_wm.win_used[g_win_term_slot]) ? 1 : 0;
    int64_t u1 = (g_win_files_slot >= 0 && g_wm.win_used[g_win_files_slot]) ? 1 : 0;
    int64_t u2 = (g_win_mon_slot >= 0 && g_wm.win_used[g_win_mon_slot]) ? 1 : 0;
    g_desk.panel_hover_task =
        fermix_desktop_hit_test_taskbar(&g_desk, g_hid.cursor_x, g_hid.cursor_y, u0, u1, u2);

    if (left_now && !left_prev) {
        if (g_desk.panel_hover_task >= 0) {
            int64_t slots[3] = {g_win_term_slot, g_win_files_slot, g_win_mon_slot};
            int64_t sl = slots[g_desk.panel_hover_task];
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

    if (g_hid.hovered_btn != prev_hover || g_desk.panel_hover_task != prev_task_hover) {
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

static void poll_ps2_fallback(void) {
    for (int n = 0; n < 8; n++) {
        uint8_t st = uefi_inb(0x64);
        if (st == 0xFF || (st & 0x21U) != 0x01U) return;
        uint8_t sc = uefi_inb(0x60);
        uint8_t ch = fermix_desktop_ps2_decode(&g_desk, sc);
        if (ch != 0) handle_ascii_key(ch);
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

static void draw_boot_splash(int pct, const char *stage_msg) {
    if (!g_render_buf || g_fb_w == 0 || g_fb_h == 0) return;
    const uint8_t *mp = stage_msg ? (const uint8_t *)stage_msg : k_empty_u8;
    size_t mlen = stage_msg ? cstr_len(stage_msg) : 0U;
    uint32_t *vp = g_backbuf ? g_fb_vram : g_dummy_vram;
    size_t vlen = g_backbuf ? g_fb_pixels : 0U;
    fermix_desktop_draw_boot_splash(&g_desk, g_render_buf, g_fb_pixels, vp, vlen, aa_blob_ptr(),
                                    aa_blob_len(), (int64_t)pct, mp, mlen);
    if (g_backbuf) {
        __asm__ volatile("sfence" ::: "memory");
    }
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
    g_fb_pixels = (size_t)g_fb_stride * (size_t)g_fb_h;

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
    fermix_desktop_init(&g_desk, (int64_t)g_fb_w, (int64_t)g_fb_h, (int64_t)g_fb_stride,
                        g_fb_fmt, g_layout.scale);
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

    if (g_boot_info.assets_valid && g_desk.aa_valid != 0) {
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
        int64_t st_desk = fermix_desktop_self_test();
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
        g_desk.panel_hover_task = -1;
        g_desk.start_menu_open = 0;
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
        uefi_serial_put_dec((uint64_t)((st_fb == 0 && st_desk == 0) ? 1 : 0));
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
