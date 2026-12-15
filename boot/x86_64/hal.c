/* Fermix OS — Minimal x86_64 Hardware Abstraction Layer (GDT/TSS, IDT, 8259 PIC,
 * PIT Channel 0, COM1, Multiboot1 mmap handoff, CR3/CR0.WP/INVLPG, kernel thread
 * context switch glue, and QEMU debug-exit).
 *
 * Kept intentionally tiny until fermix-lang/fermix#32 delivers bare-metal
 * `raw(Asm)`, MMIO `volatile`, `--freestanding`, and pluggable `fermix_trap`.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "heap.h"
#include "kmain.h"
#include "net_dns.h"
#include "pmm.h"
#include "proc.h"
#include "sched.h"
#include "spsc.h"
#include "cap.h"
#include "domain_drv.h"
#include "elf64.h"
#include "host_bridge.h"
#include "shell.h"
#include "smp.h"
#include "vfs.h"
#include "fmxpkg.h"
#include "panel.h"
#include "terminal.h"
#include "filer.h"
#include "virtio.h"
#include "virtio_net.h"
#include "vmm.h"

/* Linker-exported page-aligned kernel section symbols. */
extern char __kernel_start[];
extern char __text_start[];
extern char __text_end[];
extern char __rodata_start[];
extern char __rodata_end[];
extern char __data_start[];
extern char __kernel_end[];
extern char stack_top[];
extern char ist1_stack_top[];

/* Assembly helpers in boot/x86_64/isr.S. */
extern uint64_t isr_stub_table[32];
extern void isr_stub_default(void);
extern void irq0_stub(void);
extern void apic_timer_stub(void);
extern void apic_spurious_stub(void);
extern const uint8_t ap_trampoline_start[];
extern const uint8_t ap_trampoline_end[];
extern void fmx_context_switch(uint64_t *old_rsp, uint64_t new_rsp);
extern void fmx_kthread_entry(void);
extern void hal_load_gdt_and_tss(const void *gdtr, uint16_t tss_selector);
extern void hal_test_trigger_de(void);
extern char hal_test_de_fault_rip[];
extern char hal_test_de_resume_rip[];
extern void hal_test_trigger_ud(void);
extern char hal_test_ud_fault_rip[];
extern char hal_test_ud_resume_rip[];
extern void hal_test_trigger_pf(uint64_t unmapped_addr);
extern int64_t hal_enter_ring3(uint64_t user_rip, uint64_t user_rsp);
extern void syscall_entry(void);
extern char hal_test_pf_fault_rip[];
extern char hal_test_pf_resume_rip[];

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint64_t base;
} DescriptorTablePtr;

typedef struct __attribute__((packed)) {
    uint32_t reserved0;
    uint64_t rsp[3];
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} Tss64;

typedef struct __attribute__((packed)) {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t ist;
    uint8_t type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t zero;
} IdtEntry;

typedef struct __attribute__((packed)) {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} TrapFrame;

typedef struct __attribute__((packed)) {
    uint32_t flags;
    uint32_t mem_lower;
    uint32_t mem_upper;
    uint32_t boot_device;
    uint32_t cmdline;
    uint32_t mods_count;
    uint32_t mods_addr;
    uint32_t syms[4];
    uint32_t mmap_length;
    uint32_t mmap_addr;
} MultibootInfo;

typedef struct __attribute__((packed)) {
    uint32_t size;
    uint64_t addr;
    uint64_t len;
    uint32_t type;
} MultibootMmapEntry;

typedef struct __attribute__((packed)) {
    uint32_t mod_start;
    uint32_t mod_end;
    uint32_t string;
    uint32_t reserved;
} MultibootModule;

static uint64_t g_mb_assets_phys = 0;
static uint64_t g_mb_assets_size = 0;
static VfsAssetsMount g_assets_mnt;

enum {
    K5_MAX_THREADS = 8,
    K5_NUM_WORKERS = 3,
    K5_STEPS_PER_WORKER = 4,
    K5_STACK_SIZE = 8192,
    K5_PIT_HZ = 200,
    K6_RING_CAP = 64,
    K6_TOTAL_MSGS = 96,
    K6_OVERFLOW_PROBES = 2,
    K6_SLICES_PER_THREAD = 3,
};

/* Static hardware tables and pure-Fermix kernel subsystem state in .bss. */
static uint64_t g_gdt[7] __attribute__((aligned(16)));
static Tss64 g_tss __attribute__((aligned(16)));
static IdtEntry g_idt[256] __attribute__((aligned(16)));

static PhysFrameAllocator g_pmm __attribute__((aligned(64)));
static VmmPageTables g_vmm __attribute__((aligned(4096)));
static KernelHeap g_heap __attribute__((aligned(64)));
static KernelScheduler g_sched __attribute__((aligned(64)));
static SpscRing64 g_k6_ring __attribute__((aligned(64)));
static uint8_t g_virtio_vq_page[4096] __attribute__((aligned(4096)));
static uint8_t g_virtio_dma_page[4096] __attribute__((aligned(4096)));
static size_t g_virtio_common_va = 0;
static size_t g_virtio_notify_va = 0;
static uint32_t g_virtio_notify_off_mul = 0;
static bool g_virtio_ready = false;

/* K13 pure-Fermix VirtIO 1.0 modern network device (`1af4:1041`) + DNS state. */
static uint8_t g_virtio_net_rx_vq[4096] __attribute__((aligned(4096)));
static uint8_t g_virtio_net_tx_vq[4096] __attribute__((aligned(4096)));
static uint8_t g_virtio_net_rx_dma[4096] __attribute__((aligned(4096)));
static uint8_t g_virtio_net_tx_dma[4096] __attribute__((aligned(4096)));
static VirtioNetState g_virtio_net __attribute__((aligned(64)));
static NetFrameBuf g_k13_tx_frame __attribute__((aligned(64)));
static NetFrameBuf g_k13_rx_frame __attribute__((aligned(64)));

/* K11 pure-Fermix VFS + capability-orchestrator Shell state. */
static VfsState g_vfs __attribute__((aligned(64)));
static ShellState g_shell __attribute__((aligned(64)));
static CapTable g_shell_caps __attribute__((aligned(64)));
static NetDriverV1 g_k11_drv_v1 __attribute__((aligned(64)));
static NetDriverV2 g_k11_drv_v2 __attribute__((aligned(64)));
static VfsSectorBuf g_k11_sec_a __attribute__((aligned(64)));
static VfsSectorBuf g_k11_sec_b __attribute__((aligned(64)));
static VfsSectorBuf g_k11_sec_c __attribute__((aligned(64)));
static VfsTextBuf g_k11_txt_in __attribute__((aligned(64)));
static VfsTextBuf g_k11_txt_out __attribute__((aligned(64)));
static ShellOutBuf g_k11_sh_out __attribute__((aligned(64)));
static ShellLineBuf g_k11_sh_line __attribute__((aligned(64)));
static ShellParsedCmd g_k11_sh_cmd __attribute__((aligned(64)));

/* K8/K9 Ring-3 syscall/sysret & pure-capability HardwareDomain state. */
static uint8_t g_syscall_stack[8192] __attribute__((aligned(16)));
uint64_t g_ring3_kernel_rsp = 0;
uint64_t g_ring3_user_rsp = 0;
uint64_t g_syscall_stack_top = 0;
int64_t g_ring3_exit_code = 0;
static volatile uint64_t g_syscall_count = 0;
static bool g_l1_exec_active = false;
static uint8_t g_l1_stdout_buf[256];
static size_t g_l1_stdout_len = 0;
static CapTable g_ring3_caps __attribute__((aligned(64)));
static NetDriverV2 g_ring3_drv __attribute__((aligned(64)));
static Elf64Image g_ring3_elf_img __attribute__((aligned(64)));

/* K10 per-process isolated CR3/PML4 + pure-Fermix ProcessManager state. */
static ProcessManager g_proc_mgr __attribute__((aligned(64)));
static VmmPageTables g_proc_vmm_a __attribute__((aligned(4096)));
static VmmPageTables g_proc_vmm_b __attribute__((aligned(4096)));
static uint8_t g_kthread_syscall_stacks[K5_MAX_THREADS][K5_STACK_SIZE] __attribute__((aligned(16)));
static uint64_t g_kthread_r3_krsp[K5_MAX_THREADS];
static uint64_t g_kthread_r3_ursp[K5_MAX_THREADS];
static int64_t g_kthread_r3_exit[K5_MAX_THREADS];
static bool g_k10_ring3_sched_active = false;
static uint64_t g_k10_proc_entry_va[K5_MAX_THREADS];
static uint64_t g_k10_proc_user_rsp[K5_MAX_THREADS];
static volatile uint64_t g_k6_prod_csum = 0;
static volatile uint64_t g_k6_cons_csum = 0;
static volatile uint64_t g_k6_produced = 0;
static volatile uint64_t g_k6_consumed = 0;
static volatile uint64_t g_k6_overflow_rejected = 0;
static volatile uint64_t g_k6_empty_rejected = 0;

static uint8_t g_kthread_stacks[K5_MAX_THREADS][K5_STACK_SIZE] __attribute__((aligned(16)));
static uint64_t g_kthread_rsp[K5_MAX_THREADS];
static volatile uint64_t g_pit_ticks = 0;
static volatile bool g_sched_active = false;

/* Controlled exception self-test state. */
static volatile bool g_exc_test_active = false;
static volatile uint64_t g_exc_expected_vec = 0;
static volatile uint64_t g_exc_expected_rip = 0;
static volatile uint64_t g_exc_resume_rip = 0;
static volatile bool g_exc_caught = false;
static volatile uint64_t g_exc_observed_vec = 0;
static volatile uint64_t g_exc_observed_err = 0;
static volatile uint64_t g_exc_observed_cr2 = 0;

/* K12: ACPI / APIC / INIT-SIPI-SIPI / True SMP (-smp 2) state & acquire/release sync. */
enum {
    K12_LAPIC_VA = 0x00450000U,
    K12_IOAPIC_VA = 0x00451000U,
    K12_TRAMP_PHYS = 0x00008000U,
    K12_MAILBOX_CR3 = 0x00008F00U,
    K12_MAILBOX_STACK = 0x00008F08U,
    K12_MAILBOX_ENTRY = 0x00008F10U,
    K12_APIC_TIMER_VEC = 0x30U,
    K12_APIC_SPURIOUS_VEC = 0xFFU,
    K12_TASKS_PER_CPU = 4U,
};

static _Atomic uint32_t g_serial_lock = 0U;
static _Atomic uint32_t g_smp_lock = 0U;
static SmpState g_smp __attribute__((aligned(64)));
static CapTable g_smp_caps __attribute__((aligned(64)));
static uint64_t g_ap_gdt[7] __attribute__((aligned(16)));
static Tss64 g_ap_tss __attribute__((aligned(16)));
static uint8_t g_ap_stack[16384] __attribute__((aligned(16)));
static uint8_t g_ap_ist1_stack[8192] __attribute__((aligned(16)));

static _Atomic uint32_t g_ap_online = 0U;
static _Atomic uint32_t g_ap_done = 0U;
static _Atomic uint32_t g_bsp_lapic_id = 0U;
static _Atomic uint32_t g_ap_observed_lapic_id = 0xFFFFFFFFU;
static _Atomic uint64_t g_bsp_apic_ticks = 0ULL;
static _Atomic uint64_t g_ap_apic_ticks = 0ULL;

static _Atomic uint32_t g_xcore_work_seq = 0U;
static _Atomic uint32_t g_xcore_done_seq = 0U;
static uint64_t g_xcore_task_id[K12_TASKS_PER_CPU];
static uint64_t g_xcore_task_payload[K12_TASKS_PER_CPU];

static _Atomic uint32_t g_cap_stage = 0U;
static int64_t g_cap_test_slot = -1;
static uint32_t g_cap_test_gen = 0U;
static _Atomic int64_t g_cap_ap_pre_rc = -99;
static _Atomic int64_t g_cap_ap_post_rc = -99;

static inline void spin_lock(_Atomic uint32_t *lock) {
    while (atomic_exchange_explicit(lock, 1U, memory_order_acquire) != 0U) {
        while (atomic_load_explicit(lock, memory_order_relaxed) != 0U) {
            __asm__ volatile("pause");
        }
    }
}

static inline void spin_unlock(_Atomic uint32_t *lock) {
    atomic_store_explicit(lock, 0U, memory_order_release);
}

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret = 0;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint32_t inl(uint16_t port) {
    uint32_t ret = 0;
    __asm__ volatile("inl %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static uint32_t pci_cfg_addr(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off) {
    return (1U << 31)
         | ((uint32_t)bus << 16)
         | ((uint32_t)(dev & 0x1FU) << 11)
         | ((uint32_t)(func & 0x07U) << 8)
         | ((uint32_t)(off & 0xFCU));
}

static uint32_t pci_read32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off) {
    outl(0xCF8, pci_cfg_addr(bus, dev, func, off));
    return inl(0xCFC);
}

static uint16_t pci_read16(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off) {
    uint32_t val = pci_read32(bus, dev, func, off);
    return (uint16_t)((val >> ((off & 2U) * 8U)) & 0xFFFFU);
}

static uint8_t pci_read8(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off) {
    uint32_t val = pci_read32(bus, dev, func, off);
    return (uint8_t)((val >> ((off & 3U) * 8U)) & 0xFFU);
}

static void pci_write16(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint16_t val) {
    uint32_t cur = pci_read32(bus, dev, func, off);
    uint32_t shift = (off & 2U) * 8U;
    cur = (cur & ~(0xFFFFU << shift)) | ((uint32_t)val << shift);
    outl(0xCF8, pci_cfg_addr(bus, dev, func, off));
    outl(0xCFC, cur);
}

static inline void io_wait(void) {
    outb(0x80, 0x00);
}

static inline uint64_t read_cr2(void) {
    uint64_t val = 0;
    __asm__ volatile("movq %%cr2, %0" : "=r"(val));
    return val;
}

static inline void write_cr3(uint64_t pml4_phys) {
    __asm__ volatile("movq %0, %%cr3" : : "r"(pml4_phys) : "memory");
}

static inline void enable_cr0_wp(void) {
    uint64_t cr0 = 0;
    __asm__ volatile("movq %%cr0, %0" : "=r"(cr0));
    cr0 |= (1ULL << 16); /* CR0.WP: enforce read-only pages in Ring 0 */
    __asm__ volatile("movq %0, %%cr0" : : "r"(cr0) : "memory");
}

static inline void invlpg_addr(uint64_t va) {
    __asm__ volatile("invlpg (%0)" : : "r"(va) : "memory");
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
    spin_lock(&g_serial_lock);
    while (*s != '\0') {
        if (*s == '\n') {
            serial_putc('\r');
        }
        serial_putc(*s);
        s++;
    }
    spin_unlock(&g_serial_lock);
}

static void serial_write_hex64(uint64_t val) {
    static const char digits[] = "0123456789abcdef";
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

[[noreturn]] void fermix_os_trap(int code) {
    fermix_os_serial_write("[fermix-os] FMX_TRAP code=");
    serial_write_i64((int64_t)code);
    fermix_os_serial_write("\n");
    fermix_os_panic("FMX_TRAP triggered in bare-metal kernel");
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

static const char *exception_mnemonic(uint64_t vec) {
    switch (vec) {
        case 0:  return "#DE";
        case 6:  return "#UD";
        case 8:  return "#DF";
        case 13: return "#GP";
        case 14: return "#PF";
        default: return "#EXC";
    }
}

void x86_64_exception_handler(TrapFrame *tf) {
    uint64_t cr2 = (tf->vector == 14ULL) ? read_cr2() : 0ULL;

    fermix_os_serial_write("[fermix-os] EXC vector=");
    serial_write_i64((int64_t)tf->vector);
    fermix_os_serial_write(" (");
    fermix_os_serial_write(exception_mnemonic(tf->vector));
    fermix_os_serial_write(") err=");
    serial_write_hex64(tf->error_code);
    fermix_os_serial_write(" rip=");
    serial_write_hex64(tf->rip);
    if (tf->vector == 14ULL) {
        fermix_os_serial_write(" cr2=");
        serial_write_hex64(cr2);
    }
    fermix_os_serial_write("\n");

    if (g_exc_test_active && tf->vector == g_exc_expected_vec && tf->rip == g_exc_expected_rip) {
        g_exc_caught = true;
        g_exc_observed_vec = tf->vector;
        g_exc_observed_err = tf->error_code;
        g_exc_observed_cr2 = cr2;
        tf->rip = g_exc_resume_rip;
        return;
    }

    fermix_os_panic("unhandled CPU exception");
}

static void pic_remap_and_unmask_irq0(void) {
    /* ICW1: initialize both 8259 PICs in cascade mode with ICW4. */
    outb(0x20, 0x11);
    io_wait();
    outb(0xA0, 0x11);
    io_wait();

    /* ICW2: remap Master IRQ0..7 -> vectors 32..39, Slave IRQ8..15 -> 40..47. */
    outb(0x21, 0x20);
    io_wait();
    outb(0xA1, 0x28);
    io_wait();

    /* ICW3: Master has Slave on IRQ2 (bit 2); Slave cascade identity = 2. */
    outb(0x21, 0x04);
    io_wait();
    outb(0xA1, 0x02);
    io_wait();

    /* ICW4: 8086/88 mode. */
    outb(0x21, 0x01);
    io_wait();
    outb(0xA1, 0x01);
    io_wait();

    /* Unmask only IRQ0 (PIT timer); mask all other IRQs on master and slave. */
    outb(0x21, 0xFE);
    outb(0xA1, 0xFF);
}

static void pic_mask_all(void) {
    outb(0x21, 0xFF);
    outb(0xA1, 0xFF);
}

static void pit_init_hz(uint32_t hz) {
    uint32_t divisor = 1193182U / hz;
    /* Channel 0, lobyte/hibyte, Mode 3 (square wave generator), binary. */
    outb(0x43, 0x36);
    outb(0x40, (uint8_t)(divisor & 0xFFU));
    outb(0x40, (uint8_t)((divisor >> 8) & 0xFFU));
}

void x86_64_irq0_handler(void) {
    g_pit_ticks++;
    if (g_sched_active) {
        (void)fermix_sched_on_tick(&g_sched);
    }
    /* Send End-of-Interrupt (EOI) to Master 8259 PIC. */
    outb(0x20, 0x20);
}

static void gdt_tss_init(void) {
    memset(&g_tss, 0, sizeof(g_tss));
    g_tss.rsp[0] = (uint64_t)(uintptr_t)stack_top;
    g_tss.ist[0] = (uint64_t)(uintptr_t)ist1_stack_top; /* IST1 for #DF */
    g_tss.iomap_base = (uint16_t)sizeof(g_tss);

    uint64_t tss_base = (uint64_t)(uintptr_t)&g_tss;
    uint64_t tss_limit = (uint64_t)(sizeof(g_tss) - 1U);

    g_gdt[0] = 0x0000000000000000ULL; /* 0x00: Null */
    g_gdt[1] = 0x00AF9A000000FFFFULL; /* 0x08: Kernel CS (64-bit RX) */
    g_gdt[2] = 0x00AF92000000FFFFULL; /* 0x10: Kernel DS (64-bit RW) */
    g_gdt[3] = 0x00AFF2000000FFFFULL; /* 0x18: User DS */
    g_gdt[4] = 0x00AFFA000000FFFFULL; /* 0x20: User CS */
    /* 0x28..0x30: 16-byte 64-bit Available TSS descriptor (type=0x9, P=1) */
    g_gdt[5] = (tss_limit & 0xFFFFULL)
             | ((tss_base & 0xFFFFFFULL) << 16)
             | (0x89ULL << 40)
             | (((tss_limit >> 16) & 0xFULL) << 48)
             | (((tss_base >> 24) & 0xFFULL) << 56);
    g_gdt[6] = (tss_base >> 32) & 0xFFFFFFFFULL;

    DescriptorTablePtr gdtr = {
        .limit = (uint16_t)(sizeof(g_gdt) - 1U),
        .base = (uint64_t)(uintptr_t)g_gdt,
    };
    hal_load_gdt_and_tss(&gdtr, 0x28U);
}

static void idt_set_gate(uint8_t vec, uint64_t handler, uint8_t ist) {
    g_idt[vec].offset_low = (uint16_t)(handler & 0xFFFFULL);
    g_idt[vec].selector = 0x08U;
    g_idt[vec].ist = ist & 0x7U;
    g_idt[vec].type_attr = 0x8EU; /* Present | DPL=0 | 64-bit Interrupt Gate */
    g_idt[vec].offset_mid = (uint16_t)((handler >> 16) & 0xFFFFULL);
    g_idt[vec].offset_high = (uint32_t)((handler >> 32) & 0xFFFFFFFFULL);
    g_idt[vec].zero = 0U;
}

static void idt_init(void) {
    uint64_t def_handler = (uint64_t)(uintptr_t)isr_stub_default;
    for (uint32_t i = 0; i < 256U; i++) {
        idt_set_gate((uint8_t)i, def_handler, 0U);
    }
    for (uint32_t i = 0; i < 32U; i++) {
        uint8_t ist = (i == 8U) ? 1U : 0U; /* Use IST1 for #DF (vector 8) */
        idt_set_gate((uint8_t)i, isr_stub_table[i], ist);
    }
    /* Vector 32: 8259 PIC Master IRQ0 (PIT timer). */
    idt_set_gate(32U, (uint64_t)(uintptr_t)irq0_stub, 0U);
    /* Vector 48 (0x30): Local APIC Periodic Timer IRQ. */
    idt_set_gate((uint8_t)K12_APIC_TIMER_VEC, (uint64_t)(uintptr_t)apic_timer_stub, 0U);
    /* Vector 255 (0xFF): Local APIC Spurious Interrupt. */
    idt_set_gate((uint8_t)K12_APIC_SPURIOUS_VEC, (uint64_t)(uintptr_t)apic_spurious_stub, 0U);

    DescriptorTablePtr idtr = {
        .limit = (uint16_t)(sizeof(g_idt) - 1U),
        .base = (uint64_t)(uintptr_t)g_idt,
    };
    __asm__ volatile("lidt (%0)" : : "r"(&idtr) : "memory");
}

static bool run_k1_exception_tests(void) {
    /* Test #DE (vector 0) */
    g_exc_caught = false;
    g_exc_expected_vec = 0ULL;
    g_exc_expected_rip = (uint64_t)(uintptr_t)hal_test_de_fault_rip;
    g_exc_resume_rip = (uint64_t)(uintptr_t)hal_test_de_resume_rip;
    g_exc_test_active = true;
    hal_test_trigger_de();
    g_exc_test_active = false;
    if (!g_exc_caught || g_exc_observed_vec != 0ULL) {
        return false;
    }

    /* Test #UD (vector 6) */
    g_exc_caught = false;
    g_exc_expected_vec = 6ULL;
    g_exc_expected_rip = (uint64_t)(uintptr_t)hal_test_ud_fault_rip;
    g_exc_resume_rip = (uint64_t)(uintptr_t)hal_test_ud_resume_rip;
    g_exc_test_active = true;
    hal_test_trigger_ud();
    g_exc_test_active = false;
    if (!g_exc_caught || g_exc_observed_vec != 6ULL) {
        return false;
    }

    return true;
}

static void init_k2_pmm_from_multiboot(uint32_t mb_magic, uint32_t mb_info_addr) {
    fermix_pmm_init(&g_pmm);

    if (mb_magic != 0x2BADB002U || mb_info_addr == 0U) {
        fermix_os_panic("K2: invalid Multiboot1 magic/info pointer");
    }

    const MultibootInfo *mbi = (const MultibootInfo *)(uintptr_t)mb_info_addr;
    if ((mbi->flags & (1U << 6)) == 0U || mbi->mmap_length == 0U) {
        fermix_os_panic("K2: Multiboot1 mmap missing");
    }

    uint64_t cursor = (uint64_t)mbi->mmap_addr;
    uint64_t end = cursor + (uint64_t)mbi->mmap_length;
    while (cursor < end) {
        const MultibootMmapEntry *ent = (const MultibootMmapEntry *)(uintptr_t)cursor;
        if (ent->type == 1U && ent->len > 0ULL && ent->addr < 0x10000000ULL) {
            fermix_pmm_add_usable_region(&g_pmm, (int64_t)ent->addr, (int64_t)ent->len);
        }
        uint64_t step = (uint64_t)ent->size + 4ULL;
        if (step < 24ULL) {
            break;
        }
        cursor += step;
    }

    /* Reserve low 1 MiB, kernel image, and Multiboot metadata. */
    int64_t kstart = (int64_t)(uintptr_t)__kernel_start;
    int64_t kend = (int64_t)(uintptr_t)__kernel_end;
    fermix_pmm_reserve_region(&g_pmm, 0, 0x00100000LL);
    fermix_pmm_reserve_region(&g_pmm, kstart, kend - kstart);
    fermix_pmm_reserve_region(&g_pmm, (int64_t)mb_info_addr, (int64_t)sizeof(MultibootInfo));
    fermix_pmm_reserve_region(&g_pmm, (int64_t)mbi->mmap_addr, (int64_t)mbi->mmap_length);

    /* Issue #27 P2: reserve Multiboot module table and payload slices before PMM allocations. */
    g_mb_assets_phys = 0;
    g_mb_assets_size = 0;
    if ((mbi->flags & (1U << 3)) != 0U && mbi->mods_count > 0U && mbi->mods_addr != 0U) {
        uint64_t mod_table_bytes = (uint64_t)mbi->mods_count * (uint64_t)sizeof(MultibootModule);
        fermix_pmm_reserve_region(&g_pmm, (int64_t)mbi->mods_addr, (int64_t)mod_table_bytes);
        const MultibootModule *mods = (const MultibootModule *)(uintptr_t)mbi->mods_addr;
        for (uint32_t i = 0; i < mbi->mods_count; i++) {
            if (mods[i].mod_end > mods[i].mod_start) {
                uint64_t msz = (uint64_t)(mods[i].mod_end - mods[i].mod_start);
                fermix_pmm_reserve_region(&g_pmm, (int64_t)mods[i].mod_start, (int64_t)msz);
                if (g_mb_assets_size == 0ULL) {
                    g_mb_assets_phys = (uint64_t)mods[i].mod_start;
                    g_mb_assets_size = msz;
                }
            }
        }
    }

    int64_t rc = fermix_pmm_self_test(&g_pmm, kend);
    if (rc != 0) {
        fermix_os_serial_write("[fermix-os] K2 PMM self-test failed rc=");
        serial_write_i64(rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K2 PMM self-test failed");
    }

    fermix_os_serial_write("[fermix-os] K2 PMM ok | usable_frames=");
    serial_write_i64(fermix_pmm_usable_count(&g_pmm));
    fermix_os_serial_write(" free_frames=");
    serial_write_i64(fermix_pmm_free_count(&g_pmm));
    fermix_os_serial_write(" PASS\n");
}

static void init_and_verify_k3_vmm(void) {
    int64_t pool_phys = (int64_t)(uintptr_t)&g_vmm.entries[0];
    if (fermix_vmm_init(&g_vmm, pool_phys) != 0) {
        fermix_os_panic("K3 VMM init failed");
    }

    int64_t text_s = (int64_t)(uintptr_t)__text_start;
    int64_t text_e = (int64_t)(uintptr_t)__text_end;
    int64_t ro_s = (int64_t)(uintptr_t)__rodata_start;
    int64_t ro_e = (int64_t)(uintptr_t)__rodata_end;
    int64_t data_s = (int64_t)(uintptr_t)__data_start;

    /* Identity-map first 4 MiB in 4 KiB pages with strict W^X permissions. */
    for (int64_t addr = 0; addr < 0x00400000LL; addr += 4096LL) {
        int64_t perm = 3; /* PERM_RW_NX */
        if (addr >= text_s && addr < text_e) {
            perm = 1; /* PERM_RX (.text) */
        } else if (addr >= ro_s && addr < ro_e) {
            perm = 2; /* PERM_RO_NX (.rodata) */
        }
        if (fermix_vmm_map_4k(&g_vmm, addr, addr, perm) != 0) {
            fermix_os_panic("K3 VMM 4K map failed");
        }
    }

    /* Leave [0x00400000, 0x00600000) unmapped for dynamic VMM & #PF tests. */
    /* Identity-map [0x00600000, 0x40000000) via 2 MiB RW+NX large pages. */
    for (int64_t addr = 0x00600000LL; addr < 0x40000000LL; addr += 0x00200000LL) {
        if (fermix_vmm_map_2m(&g_vmm, addr, addr, 3) != 0) {
            fermix_os_panic("K3 VMM 2M map failed");
        }
    }

    /* Activate Ring-0 write-protect and switch CR3 to pure-Fermix PML4. */
    enable_cr0_wp();
    write_cr3((uint64_t)pool_phys);

    int64_t test_pa = fermix_pmm_alloc(&g_pmm);
    if (test_pa < 0) {
        fermix_os_panic("K3 VMM test frame alloc failed");
    }

    int64_t wx_rc = fermix_vmm_verify_wx(&g_vmm, text_s, ro_s, data_s, 0x00401000LL, test_pa);
    if (wx_rc != 0) {
        fermix_os_serial_write("[fermix-os] K3 VMM W^X verify failed rc=");
        serial_write_i64(wx_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K3 VMM W^X verification failed");
    }

    /* Live hardware mapping test: map -> write/read -> unmap -> controlled #PF. */
    const int64_t live_va = 0x00402000LL;
    if (fermix_vmm_map_4k(&g_vmm, live_va, test_pa, 3) != 0) {
        fermix_os_panic("K3 VMM live map failed");
    }
    invlpg_addr((uint64_t)live_va);

    volatile uint64_t *mapped_ptr = (volatile uint64_t *)(uintptr_t)live_va;
    *mapped_ptr = 0x5A5A464D5831ULL;
    if (*mapped_ptr != 0x5A5A464D5831ULL) {
        fermix_os_panic("K3 VMM live memory readback mismatch");
    }

    if (fermix_vmm_unmap_4k(&g_vmm, live_va) != test_pa) {
        fermix_os_panic("K3 VMM live unmap failed");
    }
    invlpg_addr((uint64_t)live_va);

    /* Trigger controlled #PF on unmapped live_va and verify IDT catches vector 14 + CR2. */
    g_exc_caught = false;
    g_exc_expected_vec = 14ULL;
    g_exc_expected_rip = (uint64_t)(uintptr_t)hal_test_pf_fault_rip;
    g_exc_resume_rip = (uint64_t)(uintptr_t)hal_test_pf_resume_rip;
    g_exc_test_active = true;
    hal_test_trigger_pf((uint64_t)live_va);
    g_exc_test_active = false;
    if (!g_exc_caught || g_exc_observed_vec != 14ULL || g_exc_observed_cr2 != (uint64_t)live_va) {
        fermix_os_panic("K3 VMM controlled #PF verification failed");
    }

    if (fermix_pmm_free(&g_pmm, test_pa) != 0) {
        fermix_os_panic("K3 VMM test frame free failed");
    }

    fermix_os_serial_write("[fermix-os] K3 VMM ok | cr3_wx=1 #PF=14 cr2=");
    serial_write_hex64(g_exc_observed_cr2);
    fermix_os_serial_write(" PASS\n");
}

static void init_and_verify_k4_heap(void) {
    /* Back the 16 KiB kernel heap with 4 real PMM frames mapped RW+NX via VMM. */
    const int64_t heap_va_base = 0x00410000LL;
    for (int64_t page = 0; page < 4; page++) {
        int64_t pa = fermix_pmm_alloc(&g_pmm);
        if (pa < 0) {
            fermix_os_panic("K4 HEAP PMM frame alloc failed");
        }
        int64_t va = heap_va_base + page * 4096LL;
        if (fermix_vmm_map_4k(&g_vmm, va, pa, 3) != 0) {
            fermix_os_panic("K4 HEAP VMM map failed");
        }
        invlpg_addr((uint64_t)va);
    }

    int64_t rc = fermix_heap_self_test(&g_heap, heap_va_base);
    if (rc != 0) {
        fermix_os_serial_write("[fermix-os] K4 HEAP self-test failed rc=");
        serial_write_i64(rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K4 HEAP self-test failed");
    }

    /* Live hardware read/write smoke test on a heap-allocated RW+NX block. */
    int64_t ptr_addr = fermix_heap_alloc(&g_heap, 128);
    if (ptr_addr < heap_va_base) {
        fermix_os_panic("K4 HEAP live alloc failed");
    }
    volatile uint64_t *slot = (volatile uint64_t *)(uintptr_t)ptr_addr;
    *slot = 0x464D583448454150ULL;
    if (*slot != 0x464D583448454150ULL) {
        fermix_os_panic("K4 HEAP live memory readback mismatch");
    }
    if (fermix_heap_free(&g_heap, ptr_addr) != 0) {
        fermix_os_panic("K4 HEAP live free failed");
    }

    fermix_os_serial_write("[fermix-os] K4 HEAP ok | slab+coalesce+oob+double_free PASS\n");
}

/* K5/K10: Kernel thread & per-process CR3 context-switch helpers. */
static void kthread_prepare_switch_state(int64_t prev, int64_t next) {
    if (g_k10_ring3_sched_active) {
        g_kthread_r3_krsp[prev] = g_ring3_kernel_rsp;
        g_kthread_r3_ursp[prev] = g_ring3_user_rsp;
        g_kthread_r3_exit[prev] = g_ring3_exit_code;

        g_ring3_kernel_rsp = g_kthread_r3_krsp[next];
        g_ring3_user_rsp = g_kthread_r3_ursp[next];
        g_ring3_exit_code = g_kthread_r3_exit[next];
        g_syscall_stack_top = (uint64_t)(uintptr_t)(&g_kthread_syscall_stacks[next][K5_STACK_SIZE]);

        int64_t next_pid = (next == 0) ? 0 : fermix_proc_find_by_tid(&g_proc_mgr, next);
        if (next_pid >= 0) {
            (void)fermix_proc_switch(&g_proc_mgr, next_pid);
        }
    }
    int64_t next_cr3 = fermix_sched_get_cr3(&g_sched, next);
    if (next_cr3 > 0) {
        write_cr3((uint64_t)next_cr3);
    }
}

static void kthread_yield_locked(void) {
    int64_t prev = fermix_sched_current(&g_sched);
    int64_t next = fermix_sched_yield(&g_sched);
    if (next >= 0 && next < K5_MAX_THREADS && prev >= 0 && prev < K5_MAX_THREADS && next != prev) {
        kthread_prepare_switch_state(prev, next);
        fmx_context_switch(&g_kthread_rsp[prev], g_kthread_rsp[next]);
    }
}

[[noreturn]] void kthread_on_exit(void) {
    __asm__ volatile("cli" : : : "memory");
    int64_t prev = fermix_sched_current(&g_sched);
    int64_t next = fermix_sched_exit_current(&g_sched);
    if (next < 0 || next >= K5_MAX_THREADS || prev < 0 || prev >= K5_MAX_THREADS || next == prev) {
        fermix_os_panic("K5 SCHED exited with no runnable thread");
    }
    kthread_prepare_switch_state(prev, next);
    fmx_context_switch(&g_kthread_rsp[prev], g_kthread_rsp[next]);
    fermix_os_panic("K5 SCHED resumed an exited thread");
}

static void wait_one_pit_tick(void) {
    uint64_t start = g_pit_ticks;
    while (g_pit_ticks == start) {
        __asm__ volatile("sti; hlt" : : : "memory");
    }
}

static void kworker_entry(int64_t tid) {
    for (int64_t step = 0; step < K5_STEPS_PER_WORKER; step++) {
        wait_one_pit_tick();
        __asm__ volatile("cli" : : : "memory");
        int64_t done = fermix_sched_record_work(&g_sched, tid);
        if (done != step + 1) {
            fermix_os_panic("K5 SCHED worker step accounting mismatch");
        }
        kthread_yield_locked();
        __asm__ volatile("sti" : : : "memory");
    }
}

static void kthread_prepare_stack(int64_t tid, void (*entry)(int64_t)) {
    uint64_t *sp = (uint64_t *)(uintptr_t)(&g_kthread_stacks[tid][K5_STACK_SIZE]);
    /* Initial frame popped by fmx_context_switch: r15, r14, r13, r12, rbx, rbp, ret RIP */
    *(--sp) = (uint64_t)(uintptr_t)fmx_kthread_entry; /* ret target */
    *(--sp) = 0ULL;                                   /* rbp */
    *(--sp) = 0ULL;                                   /* rbx */
    *(--sp) = (uint64_t)(uintptr_t)entry;             /* r12 = worker fn */
    *(--sp) = (uint64_t)tid;                          /* r13 = tid arg */
    *(--sp) = 0ULL;                                   /* r14 */
    *(--sp) = 0ULL;                                   /* r15 */
    g_kthread_rsp[tid] = (uint64_t)(uintptr_t)sp;
}

static void init_and_verify_k5_sched(void) {
    int64_t unit_rc = fermix_sched_self_test();
    if (unit_rc != 0) {
        fermix_os_serial_write("[fermix-os] K5 SCHED unit self-test failed rc=");
        serial_write_i64(unit_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K5 SCHED unit self-test failed");
    }

    if (fermix_sched_init(&g_sched, 1) != 0) {
        fermix_os_panic("K5 SCHED init failed");
    }

    for (int64_t w = 1; w <= K5_NUM_WORKERS; w++) {
        int64_t tid = fermix_sched_spawn(&g_sched, 1);
        if (tid != w) {
            fermix_os_panic("K5 SCHED worker spawn failed");
        }
        kthread_prepare_stack(tid, kworker_entry);
    }

    g_pit_ticks = 0;
    g_sched_active = true;
    pic_remap_and_unmask_irq0();
    pit_init_hz(K5_PIT_HZ);

    /* Drive round-robin scheduling until all worker threads complete. */
    for (;;) {
        __asm__ volatile("cli" : : : "memory");
        if (fermix_sched_pending_workers(&g_sched) == 0) {
            break;
        }
        kthread_yield_locked();
    }

    pic_mask_all();
    g_sched_active = false;

    int64_t reaped = fermix_sched_reap(&g_sched);
    if (reaped != K5_NUM_WORKERS) {
        fermix_os_panic("K5 SCHED reap count mismatch");
    }

    int64_t verify_rc = fermix_sched_verify_interleaving(&g_sched, K5_NUM_WORKERS, K5_STEPS_PER_WORKER);
    if (verify_rc != 0) {
        fermix_os_serial_write("[fermix-os] K5 SCHED interleaving verify failed rc=");
        serial_write_i64(verify_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K5 SCHED interleaving verification failed");
    }

    fermix_os_serial_write("[fermix-os] K5 SCHED ok | pit_hz=");
    serial_write_i64(K5_PIT_HZ);
    fermix_os_serial_write(" ticks=");
    serial_write_i64(fermix_sched_ticks(&g_sched));
    fermix_os_serial_write(" threads=");
    serial_write_i64(K5_NUM_WORKERS);
    fermix_os_serial_write(" work=");
    serial_write_i64(fermix_sched_work_done(&g_sched, 1));
    fermix_os_serial_write("/");
    serial_write_i64(fermix_sched_work_done(&g_sched, 2));
    fermix_os_serial_write("/");
    serial_write_i64(fermix_sched_work_done(&g_sched, 3));
    fermix_os_serial_write(" rr_interleave=");
    serial_write_i64(K5_NUM_WORKERS * K5_STEPS_PER_WORKER);
    fermix_os_serial_write(" switches=");
    serial_write_i64(fermix_sched_switches(&g_sched));
    fermix_os_serial_write(" reaped=");
    serial_write_i64(reaped);
    fermix_os_serial_write(" PASS\n");
}

/* K6: Pure-Fermix lock-free SPSC ring buffer (from fermix-wheels `fmx_spsc`)
 * exercised across real K5 PIT-scheduled producer & consumer kernel threads.
 */
static inline uint64_t k6_encode_frame(uint64_t seq) {
    uint64_t tag = (seq * 0x9E3779B1ULL + 0x464D5836ULL) & 0xFFFFFFFFULL;
    return (seq << 32) | tag;
}

static inline uint64_t k6_mix_checksum(uint64_t acc, uint64_t frame) {
    return (acc ^ frame) * 0x100000001B3ULL;
}

static void k6_producer_entry(int64_t tid) {
    static const uint64_t burst_sizes[K6_SLICES_PER_THREAD] = {64ULL, 16ULL, 16ULL};
    uint64_t seq = 0;
    uint64_t csum = 0xCBF29CE484222325ULL;

    for (int64_t slice = 0; slice < K6_SLICES_PER_THREAD; slice++) {
        wait_one_pit_tick();
        uint64_t count = burst_sizes[slice];
        for (uint64_t i = 0; i < count; i++) {
            uint64_t frame = k6_encode_frame(seq);
            if (spsc_push(&g_k6_ring, frame) != 0) {
                fermix_os_panic("K6 SPSC producer unexpected push failure");
            }
            csum = k6_mix_checksum(csum, frame);
            seq++;
        }
        if (slice == 0) {
            if (spsc_is_full(&g_k6_ring) != 1 || spsc_free(&g_k6_ring) != 0ULL) {
                fermix_os_panic("K6 SPSC expected full ring after initial burst");
            }
            for (uint64_t p = 0; p < (uint64_t)K6_OVERFLOW_PROBES; p++) {
                if (spsc_push(&g_k6_ring, 0xDEAD0000ULL + p) != -1) {
                    fermix_os_panic("K6 SPSC expected ERR_FULL on overflow probe");
                }
                g_k6_overflow_rejected++;
            }
        }
        g_k6_produced = seq;
        g_k6_prod_csum = csum;

        __asm__ volatile("cli" : : : "memory");
        int64_t done = fermix_sched_record_work(&g_sched, tid);
        if (done != slice + 1) {
            fermix_os_panic("K6 SPSC producer work accounting mismatch");
        }
        kthread_yield_locked();
        __asm__ volatile("sti" : : : "memory");
    }
}

static void k6_consumer_entry(int64_t tid) {
    static const uint64_t drain_sizes[K6_SLICES_PER_THREAD] = {32ULL, 32ULL, 32ULL};
    uint64_t expected_seq = 0;
    uint64_t csum = 0xCBF29CE484222325ULL;

    for (int64_t slice = 0; slice < K6_SLICES_PER_THREAD; slice++) {
        wait_one_pit_tick();
        uint64_t count = drain_sizes[slice];
        for (uint64_t i = 0; i < count; i++) {
            uint64_t frame = 0;
            if (spsc_try_pop(&g_k6_ring, &frame) != 0) {
                fermix_os_panic("K6 SPSC consumer unexpected pop failure");
            }
            uint64_t expected_frame = k6_encode_frame(expected_seq);
            if (frame != expected_frame) {
                fermix_os_panic("K6 SPSC frame sequence/payload mismatch");
            }
            csum = k6_mix_checksum(csum, frame);
            expected_seq++;
        }
        if (slice == K6_SLICES_PER_THREAD - 1) {
            uint64_t dummy = 0;
            if (spsc_is_empty(&g_k6_ring) != 1 || spsc_try_pop(&g_k6_ring, &dummy) != -2) {
                fermix_os_panic("K6 SPSC expected ERR_EMPTY after final drain");
            }
            g_k6_empty_rejected++;
        }
        g_k6_consumed = expected_seq;
        g_k6_cons_csum = csum;

        __asm__ volatile("cli" : : : "memory");
        int64_t done = fermix_sched_record_work(&g_sched, tid);
        if (done != slice + 1) {
            fermix_os_panic("K6 SPSC consumer work accounting mismatch");
        }
        kthread_yield_locked();
        __asm__ volatile("sti" : : : "memory");
    }
}

static void init_and_verify_k6_spsc(void) {
    int64_t unit_rc = spsc_self_test();
    if (unit_rc != 0) {
        fermix_os_serial_write("[fermix-os] K6 SPSC unit self-test failed rc=");
        serial_write_i64(unit_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K6 SPSC unit self-test failed");
    }

    spsc_init(&g_k6_ring);
    g_k6_prod_csum = 0;
    g_k6_cons_csum = 0;
    g_k6_produced = 0;
    g_k6_consumed = 0;
    g_k6_overflow_rejected = 0;
    g_k6_empty_rejected = 0;

    if (fermix_sched_init(&g_sched, 1) != 0) {
        fermix_os_panic("K6 SPSC scheduler init failed");
    }

    int64_t prod_tid = fermix_sched_spawn(&g_sched, 1);
    int64_t cons_tid = fermix_sched_spawn(&g_sched, 1);
    if (prod_tid != 1 || cons_tid != 2) {
        fermix_os_panic("K6 SPSC worker spawn failed");
    }
    kthread_prepare_stack(prod_tid, k6_producer_entry);
    kthread_prepare_stack(cons_tid, k6_consumer_entry);

    g_pit_ticks = 0;
    g_sched_active = true;
    pic_remap_and_unmask_irq0();
    pit_init_hz(K5_PIT_HZ);

    for (;;) {
        __asm__ volatile("cli" : : : "memory");
        if (fermix_sched_pending_workers(&g_sched) == 0) {
            break;
        }
        kthread_yield_locked();
    }

    pic_mask_all();
    g_sched_active = false;

    int64_t reaped = fermix_sched_reap(&g_sched);
    if (reaped != 2) {
        fermix_os_panic("K6 SPSC reap count mismatch");
    }

    int64_t interleave_rc = fermix_sched_verify_interleaving(&g_sched, 2, K6_SLICES_PER_THREAD);
    if (interleave_rc != 0) {
        fermix_os_serial_write("[fermix-os] K6 SPSC interleaving verify failed rc=");
        serial_write_i64(interleave_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K6 SPSC interleaving verification failed");
    }

    uint64_t dropped = spsc_dropped(&g_k6_ring);
    if (g_k6_produced != (uint64_t)K6_TOTAL_MSGS || g_k6_consumed != (uint64_t)K6_TOTAL_MSGS ||
        g_k6_prod_csum != g_k6_cons_csum || dropped != (uint64_t)K6_OVERFLOW_PROBES ||
        g_k6_overflow_rejected != (uint64_t)K6_OVERFLOW_PROBES || g_k6_empty_rejected != 1ULL ||
        spsc_is_empty(&g_k6_ring) != 1) {
        fermix_os_panic("K6 SPSC producer/consumer verification failed");
    }

    fermix_os_serial_write("[fermix-os] K6 SPSC ok | cap=");
    serial_write_i64((int64_t)spsc_capacity());
    fermix_os_serial_write(" msgs=");
    serial_write_i64((int64_t)g_k6_consumed);
    fermix_os_serial_write(" wrap=1 dropped=");
    serial_write_i64((int64_t)dropped);
    fermix_os_serial_write(" empty_ok=");
    serial_write_i64((int64_t)g_k6_empty_rejected);
    fermix_os_serial_write(" csum=");
    serial_write_hex64(g_k6_cons_csum);
    fermix_os_serial_write(" ticks=");
    serial_write_i64(fermix_sched_ticks(&g_sched));
    fermix_os_serial_write(" reaped=");
    serial_write_i64(reaped);
    fermix_os_serial_write(" PASS\n");
}

/* K6: Minimal PCI discovery + VMM MMIO mapping handing control to pure-Fermix
 * VirtIO 1.0 modern block driver (`kernel/src/virtio.fmx`) + SPSC ring handoff.
 */
static uint64_t pci_read_bar_phys(uint8_t bus, uint8_t dev, uint8_t func, uint8_t bar_idx) {
    uint8_t reg = (uint8_t)(0x10U + bar_idx * 4U);
    uint32_t lo = pci_read32(bus, dev, func, reg);
    if ((lo & 1U) != 0U) {
        return 0ULL; /* I/O BAR, not MMIO */
    }
    uint64_t phys = (uint64_t)(lo & ~0xFU);
    if (((lo >> 1) & 3U) == 2U) {
        uint32_t hi = pci_read32(bus, dev, func, (uint8_t)(reg + 4U));
        phys |= ((uint64_t)hi << 32);
    }
    return phys;
}

static void init_and_verify_k6_virtio(void) {
    int64_t bf_rc = fermix_virtio_bitfield_self_test();
    if (bf_rc != 0) {
        fermix_os_serial_write("[fermix-os] K6 VIRTIO bitfield self-test failed rc=");
        serial_write_i64(bf_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K6 VIRTIO bitfield self-test failed");
    }

    bool found = false;
    uint8_t vdev = 0;
    for (uint8_t dev = 0; dev < 32U; dev++) {
        uint16_t vendor = pci_read16(0U, dev, 0U, 0x00U);
        uint16_t device = pci_read16(0U, dev, 0U, 0x02U);
        if (vendor == 0x1AF4U && device == 0x1042U) {
            found = true;
            vdev = dev;
            break;
        }
    }
    if (!found) {
        fermix_os_panic("K6 VIRTIO modern virtio-blk-pci (1af4:1042) not found on PCI bus 0");
    }

    /* Enable PCI Memory Space (bit 1) and Bus Master (bit 2). */
    uint16_t pci_cmd = pci_read16(0U, vdev, 0U, 0x04U);
    pci_write16(0U, vdev, 0U, 0x04U, (uint16_t)(pci_cmd | 0x0006U));

    uint8_t common_bar = 0xFFU;
    uint32_t common_off = 0U;
    uint8_t notify_bar = 0xFFU;
    uint32_t notify_off = 0U;
    uint32_t notify_off_mul = 0U;
    uint8_t device_bar = 0xFFU;
    uint32_t device_off = 0U;

    uint8_t cap = pci_read8(0U, vdev, 0U, 0x34U);
    for (uint32_t step = 0; step < 64U && cap >= 0x40U; step++) {
        uint8_t cap_vndr = pci_read8(0U, vdev, 0U, cap);
        uint8_t cap_next = pci_read8(0U, vdev, 0U, (uint8_t)(cap + 1U));
        if (cap_vndr == 0x09U) {
            uint8_t cfg_type = pci_read8(0U, vdev, 0U, (uint8_t)(cap + 3U));
            uint8_t bar = pci_read8(0U, vdev, 0U, (uint8_t)(cap + 4U));
            uint32_t off = pci_read32(0U, vdev, 0U, (uint8_t)(cap + 8U));
            if (cfg_type == 1U && common_bar == 0xFFU) {
                common_bar = bar;
                common_off = off;
            } else if (cfg_type == 2U && notify_bar == 0xFFU) {
                notify_bar = bar;
                notify_off = off;
                notify_off_mul = pci_read32(0U, vdev, 0U, (uint8_t)(cap + 16U));
            } else if (cfg_type == 4U && device_bar == 0xFFU) {
                device_bar = bar;
                device_off = off;
            }
        }
        cap = cap_next;
    }

    if (common_bar == 0xFFU || notify_bar == 0xFFU || device_bar == 0xFFU ||
        common_bar != notify_bar || common_bar != device_bar) {
        fermix_os_panic("K6 VIRTIO PCI capabilities incomplete or split across BARs");
    }

    uint64_t bar_pa = pci_read_bar_phys(0U, vdev, 0U, common_bar);
    if (bar_pa == 0ULL || (bar_pa & 0xFFFULL) != 0ULL) {
        fermix_os_panic("K6 VIRTIO invalid MMIO BAR physical address");
    }

    uint32_t max_off = common_off;
    if (notify_off > max_off) {
        max_off = notify_off;
    }
    if (device_off > max_off) {
        max_off = device_off;
    }
    uint32_t mmio_pages = (max_off / 4096U) + 1U;
    if (mmio_pages > 8U) {
        fermix_os_panic("K6 VIRTIO MMIO span exceeds 8-page mapping window");
    }

    /* Map VirtIO PCI MMIO BAR into K3 VMM dynamic window [0x00420000, 0x00428000). */
    const int64_t mmio_va_base = 0x00420000LL;
    for (uint32_t p = 0; p < mmio_pages; p++) {
        int64_t va = mmio_va_base + (int64_t)p * 4096LL;
        int64_t pa = (int64_t)(bar_pa + (uint64_t)p * 4096ULL);
        if (fermix_vmm_map_4k(&g_vmm, va, pa, 3) != 0) {
            fermix_os_panic("K6 VIRTIO VMM MMIO map failed");
        }
        invlpg_addr((uint64_t)va);
    }

    memset(g_virtio_vq_page, 0, sizeof(g_virtio_vq_page));
    memset(g_virtio_dma_page, 0, sizeof(g_virtio_dma_page));

    size_t common_va = (size_t)(mmio_va_base + (int64_t)common_off);
    size_t notify_va = (size_t)(mmio_va_base + (int64_t)notify_off);
    size_t device_va = (size_t)(mmio_va_base + (int64_t)device_off);

    int64_t sectors = fermix_virtio_blk_probe_and_read_sector0(
        common_va,
        notify_va,
        notify_off_mul,
        device_va,
        (size_t)(uintptr_t)g_virtio_vq_page,
        (size_t)(uintptr_t)g_virtio_dma_page
    );
    if (sectors != 128LL) {
        fermix_os_serial_write("[fermix-os] K6 VIRTIO driver failed rc=");
        serial_write_i64(sectors);
        fermix_os_serial_write("\n");
        fermix_os_panic("K6 VIRTIO probe/read failed");
    }
    g_virtio_common_va = common_va;
    g_virtio_notify_va = notify_va;
    g_virtio_notify_off_mul = notify_off_mul;
    g_virtio_ready = true;

    /* Stream the 64 u64 words of sector 0 through pure-Fermix SPSC ring and verify checksum. */
    const uint64_t *sec_words = (const uint64_t *)(const void *)(g_virtio_dma_page + 256U);
    spsc_init(&g_k6_ring);
    uint64_t in_csum = 0xCBF29CE484222325ULL;
    for (uint64_t i = 0; i < 64ULL; i++) {
        uint64_t w = sec_words[i];
        if (spsc_push(&g_k6_ring, w) != 0) {
            fermix_os_panic("K6 VIRTIO->SPSC push failed");
        }
        in_csum = k6_mix_checksum(in_csum, w);
    }
    uint64_t out_csum = 0xCBF29CE484222325ULL;
    for (uint64_t i = 0; i < 64ULL; i++) {
        uint64_t w = 0;
        if (spsc_try_pop(&g_k6_ring, &w) != 0 || w != sec_words[i]) {
            fermix_os_panic("K6 VIRTIO->SPSC pop/verify failed");
        }
        out_csum = k6_mix_checksum(out_csum, w);
    }
    if (in_csum != out_csum || spsc_is_empty(&g_k6_ring) != 1) {
        fermix_os_panic("K6 VIRTIO->SPSC checksum mismatch");
    }

    fermix_os_serial_write("[fermix-os] K6 VIRTIO ok | pci=1af4:1042 v1=1 sectors=");
    serial_write_i64(sectors);
    fermix_os_serial_write(" qsize=16 rd_status=0 magic=");
    serial_write_hex64(sec_words[0]);
    fermix_os_serial_write(" spsc_words=64 PASS\n");
}


static inline uint64_t rdmsr(uint32_t msr) {
    uint32_t lo = 0, hi = 0;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void wrmsr(uint32_t msr, uint64_t val) {
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFULL);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi));
}

static void write_le16(uint8_t *buf, size_t off, uint16_t v) {
    buf[off] = (uint8_t)(v & 0xFFU);
    buf[off + 1U] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_le32(uint8_t *buf, size_t off, uint32_t v) {
    write_le16(buf, off, (uint16_t)(v & 0xFFFFU));
    write_le16(buf, off + 2U, (uint16_t)((v >> 16) & 0xFFFFU));
}

static void write_le64(uint8_t *buf, size_t off, uint64_t v) {
    write_le32(buf, off, (uint32_t)(v & 0xFFFFFFFFULL));
    write_le32(buf, off + 4U, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

int64_t x86_64_syscall_dispatch(uint64_t num, uint64_t arg0, uint64_t arg1, uint64_t arg2) {
    g_syscall_count++;
    if (num == 1ULL) {
        /* SYS_CAP_PING: verify Ring-3 caller's CapHandle(slot=arg0, gen=arg1) via pure-Fermix CapTable. */
        int64_t cap_rc = fermix_cap_check(&g_ring3_caps, (int64_t)arg0, (uint32_t)arg1, 2U, 1U);
        DomainMessage msg;
        memset(&msg, 0, sizeof(msg));
        msg.domain_kind = 1; /* DOMAIN_HARDWARE */
        msg.op = 1ULL;       /* SVC_OP_PING */
        msg.cap_authorized = (cap_rc == 0) ? 1 : 0;
        msg.payload = arg2;
        if (fermix_domain_dispatch(&msg, &g_ring3_drv) != 0) {
            return -3;
        }
        return (int64_t)msg.result;
    }
    if (num == 2ULL) {
        /* SYS_YIELD: cooperative yield with hardware CR3 address-space switch. */
        kthread_yield_locked();
        return 0;
    }
    if (num == 3ULL) {
        /* SYS_IPC_SEND(cap_slot=arg0, cap_gen=arg1, payload=arg2). */
        int64_t pid = fermix_proc_current(&g_proc_mgr);
        return fermix_proc_ipc_send(&g_proc_mgr, pid, (int64_t)arg0, (uint32_t)arg1, arg2);
    }
    if (num == 4ULL) {
        /* SYS_IPC_RECV(cap_slot=arg0, cap_gen=arg1) -> payload or negative error. */
        int64_t pid = fermix_proc_current(&g_proc_mgr);
        uint64_t payload = 0ULL;
        int64_t sender = fermix_proc_ipc_recv(&g_proc_mgr, pid, (int64_t)arg0, (uint32_t)arg1, &payload);
        if (sender < 0) {
            return sender;
        }
        return (int64_t)payload;
    }
    if (num == 5ULL) {
        /* SYS_WRITE(fd=arg0, buf=arg1, len=arg2): L1 Ring-3 stdout capture with VA bounds check. */
        if (!g_l1_exec_active || arg0 != 1ULL || arg2 > sizeof(g_l1_stdout_buf)) {
            return -1;
        }
        if (arg2 == 0ULL) {
            return 0;
        }
        if (arg1 < 0x40000000ULL || arg1 >= 0x00007FFFFFFFE000ULL ||
            arg2 > (0x00007FFFFFFFE000ULL - arg1)) {
            return -2;
        }
        uint64_t first_page = arg1 & ~4095ULL;
        uint64_t last_page = (arg1 + arg2 - 1ULL) & ~4095ULL;
        if (fermix_vmm_translate(&g_proc_vmm_a, (int64_t)first_page) < 0 ||
            fermix_vmm_translate(&g_proc_vmm_a, (int64_t)last_page) < 0) {
            return -2;
        }
        const uint8_t *ubuf = (const uint8_t *)(uintptr_t)arg1;
        size_t avail = sizeof(g_l1_stdout_buf) - g_l1_stdout_len;
        size_t to_copy = ((size_t)arg2 < avail) ? (size_t)arg2 : avail;
        if (to_copy > 0U) {
            memcpy(g_l1_stdout_buf + g_l1_stdout_len, ubuf, to_copy);
            g_l1_stdout_len += to_copy;
        }
        return (int64_t)arg2;
    }
    if (num == 60ULL) {
        /* SYS_EXIT: exit code already recorded by syscall_entry. */
        return (int64_t)arg0;
    }
    return -1;
}

static void build_ring3_elf64_image(Elf64Image *img, uint64_t vaddr, uint32_t p_flags) {
    /* Real x86_64 Ring-3 payload:
     *   mov eax, 1            ; SYS_CAP_PING
     *   xor edi, edi          ; cap slot = 0
     *   mov esi, 1            ; cap gen  = 1
     *   mov edx, 0x12345678   ; payload
     *   syscall               ; Ring-3 -> Ring-0 -> sysretq -> Ring-3
     *   mov rdi, rax          ; exit_code = ping result
     *   mov eax, 60           ; SYS_EXIT
     *   syscall               ; clean return to Ring-0
     *   ud2
     */
    static const uint8_t k_user_code[31] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x31, 0xFF,
        0xBE, 0x01, 0x00, 0x00, 0x00,
        0xBA, 0x78, 0x56, 0x34, 0x12,
        0x0F, 0x05,
        0x48, 0x89, 0xC7,
        0xB8, 0x3C, 0x00, 0x00, 0x00,
        0x0F, 0x05,
        0x0F, 0x0B,
    };
    memset(img, 0, sizeof(*img));
    uint8_t *b = img->bytes;
    /* ELF64 header (64 bytes) */
    b[0] = 0x7F; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = 2; /* ELFCLASS64 */
    b[5] = 1; /* ELFDATA2LSB */
    b[6] = 1; /* EV_CURRENT */
    write_le16(b, 16, 2U);      /* e_type = ET_EXEC */
    write_le16(b, 18, 62U);     /* e_machine = EM_X86_64 */
    write_le32(b, 20, 1U);      /* e_version = 1 */
    write_le64(b, 24, vaddr);   /* e_entry */
    write_le64(b, 32, 64ULL);   /* e_phoff */
    write_le16(b, 52, 64U);     /* e_ehsize */
    write_le16(b, 54, 56U);     /* e_phentsize */
    write_le16(b, 56, 1U);      /* e_phnum */

    /* Program header PT_LOAD (56 bytes at offset 64) */
    write_le32(b, 64, 1U);                  /* p_type = PT_LOAD */
    write_le32(b, 68, p_flags);             /* p_flags */
    write_le64(b, 72, 128ULL);              /* p_offset */
    write_le64(b, 80, vaddr);               /* p_vaddr */
    write_le64(b, 88, vaddr);               /* p_paddr */
    write_le64(b, 96, sizeof(k_user_code)); /* p_filesz */
    write_le64(b, 104, 4096ULL);            /* p_memsz */
    write_le64(b, 112, 4096ULL);            /* p_align */

    memcpy(b + 128U, k_user_code, sizeof(k_user_code));
    img->len = (int64_t)(128U + sizeof(k_user_code));
}

static void init_and_verify_k8_ring3_and_caps(void) {
    /* 1. Pure Capability Model (#11 C1-C4) self-test: zero uid/root, attenuation, sink delegation, revocation, ephemeral burn. */
    int64_t cap_rc = fermix_cap_self_test();
    if (cap_rc != 0) {
        fermix_os_serial_write("[fermix-os] CAP self-test failed rc=");
        serial_write_i64(cap_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("CAP self-test failed");
    }

    /* 2. K8 ELF64 W^X negative test: PF_R | PF_W | PF_X (7) MUST be rejected with -7. */
    const uint64_t user_code_va = 0x00440000ULL;
    const uint64_t user_stack_va = 0x00441000ULL;
    Elf64LoadPlan plan;
    build_ring3_elf64_image(&g_ring3_elf_img, user_code_va, 7U);
    if (fermix_elf64_parse(&g_ring3_elf_img, &plan) != -7) {
        fermix_os_panic("K8 ELF64 failed to reject W^X RWX segment");
    }

    /* 3. Valid ELF64 RX image (PF_R | PF_X = 5) parsed by pure-Fermix elf64.fmx. */
    build_ring3_elf64_image(&g_ring3_elf_img, user_code_va, 5U);
    int64_t elf_rc = fermix_elf64_parse(&g_ring3_elf_img, &plan);
    if (elf_rc != 0 || plan.valid != 1 || plan.entry_va != user_code_va || plan.vmm_perm != 5) {
        fermix_os_panic("K8 ELF64 parse failed");
    }

    /* 4. Allocate real PMM frames and map user code (PERM_USER_RX=5) + user stack (PERM_USER_RW_NX=7). */
    int64_t code_pa = fermix_pmm_alloc(&g_pmm);
    int64_t stack_pa = fermix_pmm_alloc(&g_pmm);
    if (code_pa <= 0 || stack_pa <= 0) {
        fermix_os_panic("K8 PMM user frame alloc failed");
    }
    /* Verify VMM also rejects userland RWX (PERM_USER_RWX_FORBIDDEN=8). */
    if (fermix_vmm_map_4k(&g_vmm, (int64_t)user_code_va, code_pa, 8) != -3) {
        fermix_os_panic("K8 VMM failed to reject userland RWX");
    }
    if (fermix_vmm_map_4k(&g_vmm, (int64_t)user_code_va, code_pa, plan.vmm_perm) != 0) {
        fermix_os_panic("K8 VMM map user code failed");
    }
    if (fermix_vmm_map_4k(&g_vmm, (int64_t)user_stack_va, stack_pa, 7) != 0) {
        fermix_os_panic("K8 VMM map user stack failed");
    }
    /* Copy ELF PT_LOAD payload via kernel-mapped temporary RW alias or identity map, then flush TLB. */
    if (fermix_vmm_map_4k(&g_vmm, 0x00442000LL, code_pa, 3) != 0) {
        fermix_os_panic("K8 VMM map temp code copy failed");
    }
    invlpg_addr(0x00442000ULL);
    memset((void *)(uintptr_t)0x00442000ULL, 0, 4096U);
    memcpy(
        (void *)(uintptr_t)0x00442000ULL,
        g_ring3_elf_img.bytes + plan.seg_offset,
        (size_t)plan.seg_filesz
    );
    (void)fermix_vmm_unmap_4k(&g_vmm, 0x00442000LL);
    invlpg_addr(0x00442000ULL);
    invlpg_addr(user_code_va);
    invlpg_addr(user_stack_va);

    /* 5. Provision narrow NetCap(READ) to Ring-3 HardwareDomain task (zero uid/root). */
    fermix_cap_table_init(&g_ring3_caps, 42, 1);
    int64_t net_slot = fermix_cap_mint(&g_ring3_caps, 2U, 0x4E455401ULL, 1U);
    if (net_slot != 0) {
        fermix_os_panic("K8 cap mint failed");
    }

    /* 6. Enable x86_64 SYSCALL/SYSRET MSRs: EFER.SCE, STAR, LSTAR, SFMASK. */
    g_syscall_stack_top = (uint64_t)(uintptr_t)(g_syscall_stack + sizeof(g_syscall_stack));
    g_syscall_count = 0;
    uint64_t efer = rdmsr(0xC0000080U);
    wrmsr(0xC0000080U, efer | 1ULL); /* IA32_EFER.SCE */
    /* STAR[47:32] = 0x0008 (Kernel CS=0x08, SS=0x10); STAR[63:48] = 0x0010 (User SS=0x1B, CS=0x23). */
    wrmsr(0xC0000081U, (0x0010ULL << 48) | (0x0008ULL << 32));
    wrmsr(0xC0000082U, (uint64_t)(uintptr_t)syscall_entry);
    wrmsr(0xC0000084U, 0x200ULL); /* Mask IF on syscall entry */

    /* 7. Execute real Ring-3 ELF64 binary (CPL=3 -> syscall -> sysretq -> syscall SYS_EXIT). */
    int64_t exit_code = hal_enter_ring3(plan.entry_va, user_stack_va + 4080ULL);
    int64_t expected = (int64_t)((0x12345678ULL ^ 0x464D5800ULL) + 1ULL);
    if (exit_code != expected || g_syscall_count != 2ULL) {
        fermix_os_serial_write("[fermix-os] K8 RING3 mismatch exit=");
        serial_write_hex64((uint64_t)exit_code);
        fermix_os_serial_write(" syscalls=");
        serial_write_i64((int64_t)g_syscall_count);
        fermix_os_serial_write("\n");
        fermix_os_panic("K8 Ring-3 syscall/sysret verification failed");
    }

    fermix_os_serial_write("[fermix-os] K8 RING3 ok | elf64_wx=1 cpl=3 syscalls=");
    serial_write_i64((int64_t)g_syscall_count);
    fermix_os_serial_write(" cap_ping=");
    serial_write_hex64((uint64_t)exit_code);
    fermix_os_serial_write(" PASS\n");
}

static void init_and_verify_k9_hot_upgrade(void) {
    int64_t rc = fermix_k9_hot_upgrade_self_test();
    if (rc != 0) {
        fermix_os_serial_write("[fermix-os] K9 HOT-UPGRADE failed rc=");
        serial_write_i64(rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K9 FMX1 hot-upgrade self-test failed");
    }
    fermix_os_serial_write(
        "[fermix-os] K9 HOT-UPGRADE ok | fmx1_vwt=1 v1->v2_pkts=16->32 domains=bare/hw/lang PASS\n"
    );
}

static void build_custom_elf64_image(
    Elf64Image *img,
    uint64_t vaddr,
    uint32_t p_flags,
    const uint8_t *code,
    size_t code_len
) {
    memset(img, 0, sizeof(*img));
    uint8_t *b = img->bytes;
    b[0] = 0x7F; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = 2; /* ELFCLASS64 */
    b[5] = 1; /* ELFDATA2LSB */
    b[6] = 1; /* EV_CURRENT */
    write_le16(b, 16, 2U);      /* e_type = ET_EXEC */
    write_le16(b, 18, 62U);     /* e_machine = EM_X86_64 */
    write_le32(b, 20, 1U);      /* e_version = 1 */
    write_le64(b, 24, vaddr);   /* e_entry */
    write_le64(b, 32, 64ULL);   /* e_phoff */
    write_le16(b, 52, 64U);     /* e_ehsize */
    write_le16(b, 54, 56U);     /* e_phentsize */
    write_le16(b, 56, 1U);      /* e_phnum */

    write_le32(b, 64, 1U);              /* p_type = PT_LOAD */
    write_le32(b, 68, p_flags);         /* p_flags */
    write_le64(b, 72, 128ULL);          /* p_offset */
    write_le64(b, 80, vaddr);           /* p_vaddr */
    write_le64(b, 88, vaddr);           /* p_paddr */
    write_le64(b, 96, (uint64_t)code_len); /* p_filesz */
    write_le64(b, 104, 4096ULL);        /* p_memsz */
    write_le64(b, 112, 4096ULL);        /* p_align */

    memcpy(b + 128U, code, code_len);
    img->len = (int64_t)(128U + code_len);
}

static void k10_copy_to_phys_frame(int64_t phys_addr, const uint8_t *src_data, size_t len) {
    const int64_t tmp_va = 0x00443000LL;
    if (fermix_vmm_map_4k(&g_vmm, tmp_va, phys_addr, 3) != 0) {
        fermix_os_panic("K10 temp frame map failed");
    }
    invlpg_addr((uint64_t)tmp_va);
    memset((void *)(uintptr_t)tmp_va, 0, 4096U);
    if (src_data != nullptr && len > 0U) {
        memcpy((void *)(uintptr_t)tmp_va, src_data, len);
    }
    (void)fermix_vmm_unmap_4k(&g_vmm, tmp_va);
    invlpg_addr((uint64_t)tmp_va);
}

static uint64_t k10_read_u64_phys_frame(int64_t phys_addr) {
    const int64_t tmp_va = 0x00443000LL;
    if (fermix_vmm_map_4k(&g_vmm, tmp_va, phys_addr, 3) != 0) {
        fermix_os_panic("K10 temp frame read map failed");
    }
    invlpg_addr((uint64_t)tmp_va);
    uint64_t val = *(const volatile uint64_t *)(const void *)(uintptr_t)tmp_va;
    (void)fermix_vmm_unmap_4k(&g_vmm, tmp_va);
    invlpg_addr((uint64_t)tmp_va);
    return val;
}

static void k10_proc_thread_entry(int64_t tid) {
    int64_t pid = fermix_proc_find_by_tid(&g_proc_mgr, tid);
    if (pid <= 0) {
        fermix_os_panic("K10 proc thread missing PID");
    }
    int64_t code = hal_enter_ring3(g_k10_proc_entry_va[tid], g_k10_proc_user_rsp[tid]);
    if (fermix_proc_exit(&g_proc_mgr, pid, code) != 0) {
        fermix_os_panic("K10 fermix_proc_exit failed");
    }
}

static void init_and_verify_k10_proc(void) {
    /* 1. Pure-Fermix K10 ProcessManager unit self-test. */
    int64_t unit_rc = fermix_proc_self_test();
    if (unit_rc != 0) {
        fermix_os_serial_write("[fermix-os] K10 PROC unit self-test failed rc=");
        serial_write_i64(unit_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K10 PROC unit self-test failed");
    }

    const uint64_t user_code_va = 0x40000000ULL;
    const uint64_t user_data_va = 0x40001000ULL;
    const uint64_t user_stack_va = 0x40002000ULL;
    const uint64_t user_rsp_top = user_stack_va + 4080ULL;

    /* Real x86_64 Ring-3 ELF64 Proc A:
     *   writes 0xCAFE0001 to 0x40001000 -> SYS_YIELD -> reads back 0xCAFE0001 ->
     *   proves ungranted slot 1 returns -4 (REVOKED) -> proves WRITE-only slot 0 rejects
     *   SYS_IPC_RECV with -6 (DENIED) -> SYS_IPC_SEND(0, 1, 0xCAFE0001) -> SYS_EXIT(41).
     */
    static const uint8_t k_proc_a_code[142] = {
        0x41, 0xBC, 0x00, 0x10, 0x00, 0x40, 0x41, 0xBD, 0x01, 0x00, 0xFE, 0xCA,
        0x4D, 0x89, 0x2C, 0x24, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x4D,
        0x8B, 0x34, 0x24, 0x4D, 0x39, 0xEE, 0x75, 0x52, 0xB8, 0x03, 0x00, 0x00,
        0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x4C,
        0x89, 0xF2, 0x0F, 0x05, 0x48, 0x83, 0xF8, 0xFC, 0x75, 0x46, 0xB8, 0x04,
        0x00, 0x00, 0x00, 0x31, 0xFF, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05,
        0x48, 0x83, 0xF8, 0xFA, 0x75, 0x32, 0xB8, 0x03, 0x00, 0x00, 0x00, 0x31,
        0xFF, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xF2, 0x0F, 0x05, 0x48,
        0x85, 0xC0, 0x75, 0x1C, 0xBF, 0x29, 0x00, 0x00, 0x00, 0xB8, 0x3C, 0x00,
        0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0xBF, 0x65, 0x00, 0x00, 0x00, 0xB8,
        0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0xBF, 0x66, 0x00, 0x00,
        0x00, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B,
    };

    /* Real x86_64 Ring-3 ELF64 Proc B (mapped at the EXACT SAME virtual addresses!):
     *   verifies *(0x40001000) == 0 -> writes 0xBEEF0002 to 0x40001000 -> SYS_YIELD ->
     *   reads back 0xBEEF0002 -> proves ungranted slot 1 returns -4 (REVOKED) ->
     *   proves READ-only slot 0 rejects SYS_IPC_SEND with -6 (DENIED) ->
     *   SYS_IPC_RECV(0, 1) == 0xCAFE0001 -> SYS_EXIT(42).
     */
    static const uint8_t k_proc_b_code[168] = {
        0x41, 0xBC, 0x00, 0x10, 0x00, 0x40, 0x49, 0x8B, 0x04, 0x24, 0x48, 0x85,
        0xC0, 0x75, 0x6F, 0x41, 0xBD, 0x02, 0x00, 0xEF, 0xBE, 0x4D, 0x89, 0x2C,
        0x24, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x4D, 0x8B, 0x34, 0x24,
        0x4D, 0x39, 0xEE, 0x75, 0x63, 0xB8, 0x04, 0x00, 0x00, 0x00, 0xBF, 0x01,
        0x00, 0x00, 0x00, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x83,
        0xF8, 0xFC, 0x75, 0x5A, 0xB8, 0x03, 0x00, 0x00, 0x00, 0x31, 0xFF, 0xBE,
        0x01, 0x00, 0x00, 0x00, 0x4C, 0x89, 0xEA, 0x0F, 0x05, 0x48, 0x83, 0xF8,
        0xFA, 0x75, 0x43, 0xB8, 0x04, 0x00, 0x00, 0x00, 0x31, 0xFF, 0xBE, 0x01,
        0x00, 0x00, 0x00, 0x0F, 0x05, 0x41, 0xBE, 0x01, 0x00, 0xFE, 0xCA, 0x4C,
        0x39, 0xF0, 0x75, 0x2A, 0xBF, 0x2A, 0x00, 0x00, 0x00, 0xB8, 0x3C, 0x00,
        0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0xBF, 0x6F, 0x00, 0x00, 0x00, 0xB8,
        0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0xBF, 0x70, 0x00, 0x00,
        0x00, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B, 0xBF, 0x71,
        0x00, 0x00, 0x00, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B,
    };

    /* 2. Clone two independent per-process CR3/PML4s sharing supervisor-only kernel mappings. */
    int64_t kernel_cr3 = fermix_vmm_cr3(&g_vmm);
    int64_t cr3_a = (int64_t)(uintptr_t)&g_proc_vmm_a.entries[0];
    int64_t cr3_b = (int64_t)(uintptr_t)&g_proc_vmm_b.entries[0];
    if (fermix_vmm_clone_kernel(&g_proc_vmm_a, &g_vmm, cr3_a) != 0 ||
        fermix_vmm_clone_kernel(&g_proc_vmm_b, &g_vmm, cr3_b) != 0) {
        fermix_os_panic("K10 VMM per-process PML4 clone failed");
    }

    /* 3. Parse both Ring-3 ELF64 executables with strict W^X enforcement. */
    Elf64LoadPlan plan_a;
    Elf64LoadPlan plan_b;
    build_custom_elf64_image(&g_ring3_elf_img, user_code_va, 5U, k_proc_a_code, sizeof(k_proc_a_code));
    if (fermix_elf64_parse(&g_ring3_elf_img, &plan_a) != 0 || plan_a.vmm_perm != 5) {
        fermix_os_panic("K10 ELF64 parse Proc A failed");
    }
    int64_t code_pa_a = fermix_pmm_alloc(&g_pmm);
    int64_t data_pa_a = fermix_pmm_alloc(&g_pmm);
    int64_t stack_pa_a = fermix_pmm_alloc(&g_pmm);
    if (code_pa_a <= 0 || data_pa_a <= 0 || stack_pa_a <= 0) {
        fermix_os_panic("K10 PMM alloc Proc A failed");
    }
    k10_copy_to_phys_frame(code_pa_a, g_ring3_elf_img.bytes + plan_a.seg_offset, (size_t)plan_a.seg_filesz);
    k10_copy_to_phys_frame(data_pa_a, nullptr, 0U);
    k10_copy_to_phys_frame(stack_pa_a, nullptr, 0U);

    build_custom_elf64_image(&g_ring3_elf_img, user_code_va, 5U, k_proc_b_code, sizeof(k_proc_b_code));
    if (fermix_elf64_parse(&g_ring3_elf_img, &plan_b) != 0 || plan_b.vmm_perm != 5) {
        fermix_os_panic("K10 ELF64 parse Proc B failed");
    }
    int64_t code_pa_b = fermix_pmm_alloc(&g_pmm);
    int64_t data_pa_b = fermix_pmm_alloc(&g_pmm);
    int64_t stack_pa_b = fermix_pmm_alloc(&g_pmm);
    if (code_pa_b <= 0 || data_pa_b <= 0 || stack_pa_b <= 0) {
        fermix_os_panic("K10 PMM alloc Proc B failed");
    }
    k10_copy_to_phys_frame(code_pa_b, g_ring3_elf_img.bytes + plan_b.seg_offset, (size_t)plan_b.seg_filesz);
    k10_copy_to_phys_frame(data_pa_b, nullptr, 0U);
    k10_copy_to_phys_frame(stack_pa_b, nullptr, 0U);

    /* 4. Map identical user VAs in isolated PML4s with strict W^X (RX code, RW+NX data/stack). */
    if (fermix_vmm_map_4k(&g_proc_vmm_a, (int64_t)user_code_va, code_pa_a, 5) != 0 ||
        fermix_vmm_map_4k(&g_proc_vmm_a, (int64_t)user_data_va, data_pa_a, 7) != 0 ||
        fermix_vmm_map_4k(&g_proc_vmm_a, (int64_t)user_stack_va, stack_pa_a, 7) != 0 ||
        fermix_vmm_map_4k(&g_proc_vmm_b, (int64_t)user_code_va, code_pa_b, 5) != 0 ||
        fermix_vmm_map_4k(&g_proc_vmm_b, (int64_t)user_data_va, data_pa_b, 7) != 0 ||
        fermix_vmm_map_4k(&g_proc_vmm_b, (int64_t)user_stack_va, stack_pa_b, 7) != 0) {
        fermix_os_panic("K10 VMM map isolated user pages failed");
    }
    if (fermix_vmm_verify_isolated(&g_proc_vmm_a, &g_proc_vmm_b, &g_vmm, (int64_t)user_code_va) != 0 ||
        fermix_vmm_verify_isolated(&g_proc_vmm_a, &g_proc_vmm_b, &g_vmm, (int64_t)user_data_va) != 0) {
        fermix_os_panic("K10 VMM isolation verification failed");
    }

    /* 5. Initialize ProcessManager + KernelScheduler; parent holds 2 caps, grants ONLY attenuated IPC0. */
    if (fermix_proc_init(&g_proc_mgr, kernel_cr3) != 0) {
        fermix_os_panic("K10 ProcessManager init failed");
    }
    int64_t p_ipc0 = fermix_proc_cap_mint(&g_proc_mgr, 0, 5U, 0ULL, 1U | 2U | 8U);
    int64_t p_ipc1 = fermix_proc_cap_mint(&g_proc_mgr, 0, 5U, 1ULL, 1U | 2U | 8U);
    if (p_ipc0 != 0 || p_ipc1 != 1) {
        fermix_os_panic("K10 parent cap mint failed");
    }
    uint32_t p_gen0 = fermix_proc_cap_gen(&g_proc_mgr, 0, p_ipc0);

    if (fermix_sched_init(&g_sched, 1) != 0 || fermix_sched_set_cr3(&g_sched, 0, kernel_cr3) != 0) {
        fermix_os_panic("K10 scheduler init failed");
    }
    int64_t tid_a = fermix_sched_spawn(&g_sched, 1);
    int64_t tid_b = fermix_sched_spawn(&g_sched, 1);
    if (tid_a != 1 || tid_b != 2 ||
        fermix_sched_set_cr3(&g_sched, tid_a, cr3_a) != 0 ||
        fermix_sched_set_cr3(&g_sched, tid_b, cr3_b) != 0) {
        fermix_os_panic("K10 scheduler thread spawn/CR3 bind failed");
    }

    int64_t pid_a = fermix_proc_spawn(&g_proc_mgr, 0, tid_a, cr3_a, plan_a.entry_va, user_rsp_top, 1);
    int64_t pid_b = fermix_proc_spawn(&g_proc_mgr, 0, tid_b, cr3_b, plan_b.entry_va, user_rsp_top, 1);
    if (pid_a != 1 || pid_b != 2) {
        fermix_os_panic("K10 fermix_proc_spawn failed");
    }
    /* Strict zero-ambient-inheritance check: newly spawned children start with 0 caps. */
    if (fermix_proc_cap_count(&g_proc_mgr, pid_a) != 0 ||
        fermix_proc_cap_count(&g_proc_mgr, pid_b) != 0) {
        fermix_os_panic("K10 child inherited ambient capabilities");
    }
    /* Explicitly grant attenuated IPC0 handles (Proc A = WRITE-only, Proc B = READ-only). */
    if (fermix_proc_cap_grant(&g_proc_mgr, 0, p_ipc0, p_gen0, pid_a, 2U) != 0 ||
        fermix_proc_cap_grant(&g_proc_mgr, 0, p_ipc0, p_gen0, pid_b, 1U) != 0) {
        fermix_os_panic("K10 attenuated cap grant failed");
    }

    g_k10_proc_entry_va[tid_a] = plan_a.entry_va;
    g_k10_proc_user_rsp[tid_a] = user_rsp_top;
    g_k10_proc_entry_va[tid_b] = plan_b.entry_va;
    g_k10_proc_user_rsp[tid_b] = user_rsp_top;
    kthread_prepare_stack(tid_a, k10_proc_thread_entry);
    kthread_prepare_stack(tid_b, k10_proc_thread_entry);

    /* 6. Run both Ring-3 ELF64 processes concurrently across hardware CR3 switches. */
    g_syscall_stack_top = (uint64_t)(uintptr_t)(&g_kthread_syscall_stacks[0][K5_STACK_SIZE]);
    g_k10_ring3_sched_active = true;
    for (;;) {
        __asm__ volatile("cli" : : : "memory");
        if (fermix_sched_pending_workers(&g_sched) == 0) {
            break;
        }
        kthread_yield_locked();
    }
    g_k10_ring3_sched_active = false;
    write_cr3((uint64_t)kernel_cr3);

    int64_t sched_reaped = fermix_sched_reap(&g_sched);
    if (sched_reaped != 2) {
        fermix_os_panic("K10 scheduler reap mismatch");
    }

    /* 7. Reap both exited Ring-3 processes via wait() and verify physical page isolation. */
    int64_t status_a = -1;
    int64_t status_b = -1;
    if (fermix_proc_wait(&g_proc_mgr, 0, pid_a, &status_a) != 0 ||
        fermix_proc_wait(&g_proc_mgr, 0, pid_b, &status_b) != 0) {
        fermix_os_panic("K10 fermix_proc_wait failed");
    }
    if (status_a != 41 || status_b != 42) {
        fermix_os_serial_write("[fermix-os] K10 PROC unexpected exit codes a=");
        serial_write_i64(status_a);
        fermix_os_serial_write(" b=");
        serial_write_i64(status_b);
        fermix_os_serial_write("\n");
        fermix_os_panic("K10 Ring-3 process verification failed");
    }
    if (fermix_proc_wait(&g_proc_mgr, 0, pid_a, &status_a) == 0) {
        fermix_os_panic("K10 double wait unexpectedly succeeded");
    }

    uint64_t phys_val_a = k10_read_u64_phys_frame(data_pa_a);
    uint64_t phys_val_b = k10_read_u64_phys_frame(data_pa_b);
    if (phys_val_a != 0xCAFE0001ULL || phys_val_b != 0xBEEF0002ULL) {
        fermix_os_panic("K10 physical memory isolation readback mismatch");
    }

    (void)fermix_pmm_free(&g_pmm, code_pa_a);
    (void)fermix_pmm_free(&g_pmm, data_pa_a);
    (void)fermix_pmm_free(&g_pmm, stack_pa_a);
    (void)fermix_pmm_free(&g_pmm, code_pa_b);
    (void)fermix_pmm_free(&g_pmm, data_pa_b);
    (void)fermix_pmm_free(&g_pmm, stack_pa_b);

    fermix_os_serial_write("[fermix-os] K10 PROC ok | procs=2 cr3_isolated=1 no_ambient_cap=1 cr3_switches=");
    serial_write_i64(fermix_sched_cr3_switches(&g_sched));
    fermix_os_serial_write(" ipc_cap=");
    serial_write_hex64(phys_val_a);
    fermix_os_serial_write(" wait_rc=");
    serial_write_i64(status_a);
    fermix_os_serial_write("/");
    serial_write_i64(status_b);
    fermix_os_serial_write(" reaped=");
    serial_write_i64(fermix_proc_reaped(&g_proc_mgr));
    fermix_os_serial_write(" PASS\n");
}


static void serial_write_bytes(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        serial_putc((char)buf[i]);
    }
}

static size_t k11_cstr_len(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static bool k11_bytes_eq_cstr(const uint8_t *buf, size_t len, const char *expected) {
    size_t elen = k11_cstr_len(expected);
    if (len != elen) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != (uint8_t)expected[i]) {
            return false;
        }
    }
    return true;
}

static void hal_virtio_read_sector(uint64_t sector, VfsSectorBuf *dst) {
    if (!g_virtio_ready) {
        fermix_os_panic("K11 VirtIO-blk device not initialized");
    }
    int64_t rc = fermix_virtio_blk_read_sector(
        g_virtio_common_va,
        g_virtio_notify_va,
        g_virtio_notify_off_mul,
        (size_t)(uintptr_t)g_virtio_vq_page,
        (size_t)(uintptr_t)g_virtio_dma_page,
        sector
    );
    if (rc != 0) {
        fermix_os_serial_write("[fermix-os] K11 VirtIO read failed sector=");
        serial_write_i64((int64_t)sector);
        fermix_os_serial_write(" rc=");
        serial_write_i64(rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K11 VirtIO-blk sector read failed");
    }
    memcpy(dst->bytes, g_virtio_dma_page + 256U, 512U);
}

static void hal_virtio_write_sector(uint64_t sector, const VfsSectorBuf *src) {
    if (!g_virtio_ready) {
        fermix_os_panic("K11 VirtIO-blk device not initialized");
    }
    memcpy(g_virtio_dma_page + 256U, src->bytes, 512U);
    int64_t rc = fermix_virtio_blk_write_sector(
        g_virtio_common_va,
        g_virtio_notify_va,
        g_virtio_notify_off_mul,
        (size_t)(uintptr_t)g_virtio_vq_page,
        (size_t)(uintptr_t)g_virtio_dma_page,
        sector
    );
    if (rc != 0) {
        fermix_os_serial_write("[fermix-os] K11 VirtIO write failed sector=");
        serial_write_i64((int64_t)sector);
        fermix_os_serial_write(" rc=");
        serial_write_i64(rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K11 VirtIO-blk sector write failed");
    }
}

static void k11_vfs_mount_from_disk(VfsState *vfs) {
    fermix_vfs_init(vfs);
    hal_virtio_read_sector(2ULL, &g_k11_sec_a);
    if (fermix_vfs_load_superblock(vfs, &g_k11_sec_a) != 0) {
        fermix_os_panic("K11 VFS superblock mount failed");
    }
    hal_virtio_read_sector(3ULL, &g_k11_sec_a);
    if (fermix_vfs_load_dir_table(vfs, &g_k11_sec_a) != 0) {
        fermix_os_panic("K11 VFS dir table mount failed");
    }
    hal_virtio_read_sector(4ULL, &g_k11_sec_a);
    if (fermix_vfs_load_file_table_half(vfs, 0, &g_k11_sec_a) != 0) {
        fermix_os_panic("K11 VFS file table half 0 mount failed");
    }
    hal_virtio_read_sector(5ULL, &g_k11_sec_a);
    if (fermix_vfs_load_file_table_half(vfs, 1, &g_k11_sec_a) != 0) {
        fermix_os_panic("K11 VFS file table half 1 mount failed");
    }
}

static void k11_bind_shell_cap(
    const char *name,
    int64_t cap_slot,
    uint32_t cap_gen,
    uint32_t kind,
    uint64_t obj_id,
    uint32_t rights,
    uint32_t one_shot
) {
    ShellNameBuf nb;
    memset(&nb, 0, sizeof(nb));
    size_t nlen = k11_cstr_len(name);
    if (nlen > sizeof(nb.bytes)) {
        fermix_os_panic("K11 shell cap name too long");
    }
    memcpy(nb.bytes, name, nlen);
    nb.len = (int64_t)nlen;
    if (fermix_shell_bind_cap(&g_shell, &nb, cap_slot, cap_gen, kind, obj_id, rights, one_shot) < 0) {
        fermix_os_panic("K11 shell bind cap failed");
    }
}

static int64_t k11_shell_exec(const char *cmd_str, uint8_t *out_bytes, size_t *out_len) {
    *out_len = 0U;
    fermix_os_serial_write("[fermix-shell] $ ");
    fermix_os_serial_write(cmd_str);
    fermix_os_serial_write("\n");

    memset(&g_k11_sh_line, 0, sizeof(g_k11_sh_line));
    size_t clen = k11_cstr_len(cmd_str);
    if (clen > sizeof(g_k11_sh_line.bytes)) {
        return -99;
    }
    memcpy(g_k11_sh_line.bytes, cmd_str, clen);
    g_k11_sh_line.len = (int64_t)clen;

    memset(&g_k11_sh_cmd, 0, sizeof(g_k11_sh_cmd));
    int64_t prc = fermix_shell_parse_cmd(&g_shell, &g_k11_sh_line, &g_k11_sh_cmd);
    if (prc != 0) {
        fermix_os_serial_write("[fermix-shell] ERR parse=");
        serial_write_i64(prc);
        fermix_os_serial_write("\n");
        return prc;
    }

    if (g_k11_sh_cmd.cmd_kind == 4) { /* caps */
        (void)fermix_shell_format_caps(&g_shell, &g_k11_sh_out);
        size_t n = (size_t)g_k11_sh_out.len;
        memcpy(out_bytes, g_k11_sh_out.bytes, n);
        *out_len = n;
        fermix_os_serial_write("[fermix-shell] ");
        serial_write_bytes(g_k11_sh_out.bytes, n);
        fermix_os_serial_write("\n");
        return 0;
    }

    if (g_k11_sh_cmd.cmd_kind == 1) { /* ls @cap */
        int64_t b = g_k11_sh_cmd.binding_idx;
        int64_t cap_rc = fermix_cap_check(
            &g_shell_caps, g_shell.cap_slot[b], g_shell.cap_gen[b], 1U, 1U
        );
        if (cap_rc != 0) {
            fermix_os_serial_write("[fermix-shell] ERR cap=");
            serial_write_i64(cap_rc);
            fermix_os_serial_write("\n");
            return cap_rc;
        }
        int64_t lrc = fermix_vfs_list_dir(
            &g_vfs, g_shell.obj_id[b], g_k11_sh_cmd.effective_rights, &g_k11_txt_out
        );
        if (lrc < 0) {
            return lrc;
        }
        size_t n = (size_t)g_k11_txt_out.len;
        memcpy(out_bytes, g_k11_txt_out.bytes, n);
        *out_len = n;
        fermix_os_serial_write("[fermix-shell] ");
        if (n == 0U) {
            fermix_os_serial_write("(empty)");
        } else {
            serial_write_bytes(g_k11_txt_out.bytes, n);
        }
        fermix_os_serial_write("\n");
        return 0;
    }

    if (g_k11_sh_cmd.cmd_kind == 2) { /* cat @cap/rel_path */
        int64_t b = g_k11_sh_cmd.binding_idx;
        int64_t cap_rc = fermix_cap_check(
            &g_shell_caps, g_shell.cap_slot[b], g_shell.cap_gen[b], 1U, 1U
        );
        if (cap_rc != 0) {
            return cap_rc;
        }
        DirPathBuf cp;
        memset(&cp, 0, sizeof(cp));
        memcpy(cp.bytes, g_k11_sh_cmd.rel_path, (size_t)g_k11_sh_cmd.rel_path_len);
        cp.len = g_k11_sh_cmd.rel_path_len;
        int64_t safe_rc = fermix_cap_dir_path_safe(&cp);
        if (safe_rc != 0) {
            fermix_os_serial_write("[fermix-shell] ERR dircap_confinement=");
            serial_write_i64(safe_rc);
            fermix_os_serial_write("\n");
            return safe_rc;
        }
        VfsPathBuf vp;
        memset(&vp, 0, sizeof(vp));
        memcpy(vp.bytes, g_k11_sh_cmd.rel_path, (size_t)g_k11_sh_cmd.rel_path_len);
        vp.len = g_k11_sh_cmd.rel_path_len;
        int64_t fslot = fermix_vfs_open_at(
            &g_vfs, g_shell.obj_id[b], g_k11_sh_cmd.effective_rights, 1U, 0, &vp
        );
        if (fslot < 0) {
            return fslot;
        }
        int64_t dsec = fermix_vfs_file_sector(&g_vfs, fslot);
        if (dsec < 0) {
            return dsec;
        }
        hal_virtio_read_sector((uint64_t)dsec, &g_k11_sec_a);
        int64_t rlen = fermix_vfs_read_file_extract(&g_vfs, fslot, &g_k11_sec_a, &g_k11_txt_out);
        if (rlen < 0) {
            return rlen;
        }
        size_t n = (size_t)rlen;
        memcpy(out_bytes, g_k11_txt_out.bytes, n);
        *out_len = n;
        fermix_os_serial_write("[fermix-shell] ");
        serial_write_bytes(g_k11_txt_out.bytes, n);
        if (n == 0U || g_k11_txt_out.bytes[n - 1U] != '\n') {
            fermix_os_serial_write("\n");
        }
        return 0;
    }

    if (g_k11_sh_cmd.cmd_kind == 3) { /* write @cap/rel_path <payload> */
        int64_t b = g_k11_sh_cmd.binding_idx;
        int64_t cap_rc = fermix_cap_check(
            &g_shell_caps, g_shell.cap_slot[b], g_shell.cap_gen[b], 1U, 2U
        );
        if (cap_rc != 0) {
            fermix_os_serial_write("[fermix-shell] ERR cap_write=");
            serial_write_i64(cap_rc);
            fermix_os_serial_write("\n");
            return cap_rc;
        }
        DirPathBuf cp;
        memset(&cp, 0, sizeof(cp));
        memcpy(cp.bytes, g_k11_sh_cmd.rel_path, (size_t)g_k11_sh_cmd.rel_path_len);
        cp.len = g_k11_sh_cmd.rel_path_len;
        int64_t safe_rc = fermix_cap_dir_path_safe(&cp);
        if (safe_rc != 0) {
            return safe_rc;
        }
        VfsPathBuf vp;
        memset(&vp, 0, sizeof(vp));
        memcpy(vp.bytes, g_k11_sh_cmd.rel_path, (size_t)g_k11_sh_cmd.rel_path_len);
        vp.len = g_k11_sh_cmd.rel_path_len;
        memset(&g_k11_txt_in, 0, sizeof(g_k11_txt_in));
        memcpy(g_k11_txt_in.bytes, g_k11_sh_cmd.payload, (size_t)g_k11_sh_cmd.payload_len);
        g_k11_txt_in.len = g_k11_sh_cmd.payload_len;
        int64_t fslot = fermix_vfs_write_file_stage(
            &g_vfs,
            g_shell.obj_id[b],
            g_k11_sh_cmd.effective_rights,
            &vp,
            &g_k11_txt_in,
            &g_k11_sec_a,
            &g_k11_sec_b,
            &g_k11_sec_c
        );
        if (fslot < 0) {
            fermix_os_serial_write("[fermix-shell] ERR vfs_write=");
            serial_write_i64(fslot);
            fermix_os_serial_write("\n");
            return fslot;
        }
        int64_t dsec = fermix_vfs_file_sector(&g_vfs, fslot);
        uint64_t ft_sec = (uint64_t)(4 + (fslot / 8));
        /* Flush data sector, file table sector, and superblock via VirtIO-blk VIRTIO_BLK_T_OUT. */
        hal_virtio_write_sector((uint64_t)dsec, &g_k11_sec_a);
        hal_virtio_write_sector(ft_sec, &g_k11_sec_b);
        hal_virtio_write_sector(2ULL, &g_k11_sec_c);
        fermix_os_serial_write("[fermix-shell] wrote sector=");
        serial_write_i64(dsec);
        fermix_os_serial_write(" bytes=");
        serial_write_i64(g_k11_txt_in.len);
        fermix_os_serial_write("\n");
        return 0;
    }

    if (g_k11_sh_cmd.cmd_kind == 5) { /* upgrade @drv0 @drv_cap */
        int64_t drv_b = g_k11_sh_cmd.binding_idx;
        int64_t cap_b = g_k11_sh_cmd.arg2_binding_idx;
        int64_t drv_rc = fermix_cap_check(
            &g_shell_caps, g_shell.cap_slot[drv_b], g_shell.cap_gen[drv_b], 3U, 2U
        );
        if (drv_rc != 0) {
            return drv_rc;
        }
        /* One-shot capability consumption: verifies RIGHT_UPGRADE and immediately burns handle! */
        int64_t burn_rc = fermix_cap_ephemeral_use_and_burn(
            &g_shell_caps, g_shell.cap_slot[cap_b], g_shell.cap_gen[cap_b], 32U
        );
        if (burn_rc != 0) {
            fermix_os_serial_write("[fermix-shell] ERR oneshot_upgrade=");
            serial_write_i64(burn_rc);
            fermix_os_serial_write("\n");
            return burn_rc;
        }
        (void)fermix_shell_mark_revoked(&g_shell, cap_b);

        Fmx1Vwt vwt1 = {827870534U, 1U, 40U, 8U, 5U, 5U};
        Fmx1Vwt vwt2 = {827870534U, 2U, 56U, 8U, 7U, 5U};
        int64_t up_rc = fermix_drv_hot_upgrade_v1_to_v2(
            &g_k11_drv_v1, &g_k11_drv_v2, &vwt1, &vwt2, 1
        );
        if (up_rc != 0) {
            return up_rc;
        }
        fermix_os_serial_write("[fermix-shell] upgraded @drv0 v1->v2 (FMX1 VWT) | @drv_cap burned\n");
        return 0;
    }

    return -98;
}

static void init_and_verify_k11_vfs_and_shell(void) {
    /* 1. Pure-Fermix unit self-tests for VFS and Shell invariants. */
    int64_t vfs_rc = fermix_vfs_self_test();
    if (vfs_rc != 0) {
        fermix_os_serial_write("[fermix-os] K11 VFS self-test failed rc=");
        serial_write_i64(vfs_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K11 VFS self-test failed");
    }
    int64_t sh_rc = fermix_shell_self_test();
    if (sh_rc != 0) {
        fermix_os_serial_write("[fermix-os] K11 SHELL self-test failed rc=");
        serial_write_i64(sh_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K11 SHELL self-test failed");
    }

    /* 2. Mount persistent FMXFS001 filesystem from VirtIO-blk (sectors 2..5). */
    k11_vfs_mount_from_disk(&g_vfs);

    /* 3. Provision named capability bindings in pure-Fermix CapTable + ShellState (zero cwd/root). */
    fermix_cap_table_init(&g_shell_caps, 11, 2);
    fermix_shell_init(&g_shell);

    int64_t s_docs = fermix_cap_mint(&g_shell_caps, 1U, 1ULL, 1U | 2U | 8U);
    uint32_t g_docs = fermix_cap_slot_gen(&g_shell_caps, s_docs);
    int64_t s_docs_ro = fermix_cap_attenuate(&g_shell_caps, s_docs, g_docs, 1U);
    uint32_t g_docs_ro = fermix_cap_slot_gen(&g_shell_caps, s_docs_ro);
    int64_t s_tmp = fermix_cap_mint(&g_shell_caps, 1U, 2ULL, 1U | 2U);
    uint32_t g_tmp = fermix_cap_slot_gen(&g_shell_caps, s_tmp);
    int64_t s_drv0 = fermix_cap_mint(&g_shell_caps, 3U, 0xD000ULL, 1U | 2U);
    uint32_t g_drv0 = fermix_cap_slot_gen(&g_shell_caps, s_drv0);
    int64_t s_drv_cap = fermix_cap_mint(&g_shell_caps, 4U, 0xD000ULL, 32U);
    uint32_t g_drv_cap = fermix_cap_slot_gen(&g_shell_caps, s_drv_cap);
    if (s_docs < 0 || s_docs_ro < 0 || s_tmp < 0 || s_drv0 < 0 || s_drv_cap < 0) {
        fermix_os_panic("K11 shell capability mint/attenuate failed");
    }

    k11_bind_shell_cap("docs", s_docs, g_docs, 1U, 1ULL, 1U | 2U | 8U, 0U);
    k11_bind_shell_cap("docs:ro", s_docs_ro, g_docs_ro, 1U, 1ULL, 1U, 0U);
    k11_bind_shell_cap("tmp", s_tmp, g_tmp, 1U, 2ULL, 1U | 2U, 0U);
    k11_bind_shell_cap("drv0", s_drv0, g_drv0, 3U, 0xD000ULL, 1U | 2U, 0U);
    k11_bind_shell_cap("drv_cap", s_drv_cap, g_drv_cap, 4U, 0xD000ULL, 32U, 1U);

    /* Prepare live v1 driver state for Shell `upgrade @drv0 @drv_cap`. */
    memset(&g_k11_drv_v1, 0, sizeof(g_k11_drv_v1));
    memset(&g_k11_drv_v2, 0, sizeof(g_k11_drv_v2));
    fermix_drv_v1_init(&g_k11_drv_v1);
    for (uint64_t p = 1ULL; p <= 4ULL; p++) {
        (void)fermix_drv_v1_handle(&g_k11_drv_v1, 0x2000ULL + p);
    }

    /* 4. Execute deterministic capability-orchestrator Shell script over COM1. */
    uint8_t out_buf[512];
    size_t out_len = 0U;

    if (k11_shell_exec("caps", out_buf, &out_len) != 0 || out_len == 0U) {
        fermix_os_panic("K11 shell `caps` failed");
    }
    if (k11_shell_exec("ls @docs", out_buf, &out_len) != 0 ||
        !k11_bytes_eq_cstr(out_buf, out_len, "hello.txt")) {
        fermix_os_panic("K11 shell `ls @docs` mismatch");
    }
    if (k11_shell_exec("ls @tmp", out_buf, &out_len) != 0 || out_len != 0U) {
        fermix_os_panic("K11 shell `ls @tmp` expected empty");
    }
    if (k11_shell_exec("cat @docs/hello.txt", out_buf, &out_len) != 0 ||
        !k11_bytes_eq_cstr(out_buf, out_len, "Hello from Fermix OS persistent capability VFS!\n")) {
        fermix_os_panic("K11 shell `cat @docs/hello.txt` mismatch");
    }
    /* Attenuated :ro DirCap allows cat, MUST reject write. */
    if (k11_shell_exec("cat @docs:ro/hello.txt", out_buf, &out_len) != 0 ||
        !k11_bytes_eq_cstr(out_buf, out_len, "Hello from Fermix OS persistent capability VFS!\n")) {
        fermix_os_panic("K11 shell `cat @docs:ro/hello.txt` failed");
    }
    if (k11_shell_exec("write @docs:ro/nope.txt x", out_buf, &out_len) != -3) {
        fermix_os_panic("K11 shell failed to reject write on @docs:ro");
    }
    /* Confinement: reject `..` traversal, global `/`, and `sudo`. */
    if (k11_shell_exec("cat @docs/../secret.txt", out_buf, &out_len) != -7) {
        fermix_os_panic("K11 shell failed to reject DirCap `..` traversal");
    }
    if (k11_shell_exec("cat /etc/passwd", out_buf, &out_len) != -5) {
        fermix_os_panic("K11 shell failed to reject global `/` path");
    }
    if (k11_shell_exec("sudo ls @docs", out_buf, &out_len) != -4) {
        fermix_os_panic("K11 shell failed to reject `sudo`");
    }
    /* Persistent write to @tmp/out.txt via VIRTIO_BLK_T_OUT. */
    if (k11_shell_exec("write @tmp/out.txt fermix-k11-persisted-ok", out_buf, &out_len) != 0) {
        fermix_os_panic("K11 shell `write @tmp/out.txt` failed");
    }
    /* Fresh remount from VirtIO-blk disk to prove persistence across clean VFS state! */
    k11_vfs_mount_from_disk(&g_vfs);
    if (k11_shell_exec("ls @tmp", out_buf, &out_len) != 0 ||
        !k11_bytes_eq_cstr(out_buf, out_len, "out.txt")) {
        fermix_os_panic("K11 post-remount `ls @tmp` mismatch");
    }
    if (k11_shell_exec("cat @tmp/out.txt", out_buf, &out_len) != 0 ||
        !k11_bytes_eq_cstr(out_buf, out_len, "fermix-k11-persisted-ok")) {
        fermix_os_panic("K11 post-remount `cat @tmp/out.txt` mismatch");
    }
    /* One-shot capability driver hot-upgrade: first succeeds, second MUST be rejected (-2 REVOKED). */
    if (k11_shell_exec("upgrade @drv0 @drv_cap", out_buf, &out_len) != 0 ||
        g_k11_drv_v2.version != 2U || g_k11_drv_v2.rx_packets != 4ULL) {
        fermix_os_panic("K11 shell first `upgrade @drv0 @drv_cap` failed");
    }
    if (k11_shell_exec("upgrade @drv0 @drv_cap", out_buf, &out_len) != -2) {
        fermix_os_panic("K11 shell second `upgrade @drv0 @drv_cap` was not revoked");
    }

    fermix_os_serial_write(
        "[fermix-os] K11 VFS+SHELL ok | blk_rw=1 persist=1 remount_ok=1 "
        "cap_confinement=1 ro_attenuate=1 oneshot_upgrade=1 PASS\n"
    );
}


/* ============================================================================
 * M4 · K12: ACPI RSDP/RSDT/MADT, 8259 PIC Disable, Local APIC / IOAPIC /
 * APIC Timer, INIT-SIPI-SIPI Real-Mode Trampoline, and True SMP (-smp 2).
 * ============================================================================ */

typedef struct __attribute__((packed)) {
    char signature[8];
    uint8_t checksum;
    char oem_id[6];
    uint8_t revision;
    uint32_t rsdt_address;
    uint32_t length;
    uint64_t xsdt_address;
    uint8_t ext_checksum;
    uint8_t reserved[3];
} AcpiRsdp;

typedef struct __attribute__((packed)) {
    char signature[4];
    uint32_t length;
    uint8_t revision;
    uint8_t checksum;
    char oem_id[6];
    char oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
} AcpiSdtHeader;

typedef struct {
    uint64_t lapic_phys;
    uint64_t ioapic_phys;
    uint8_t ioapic_id;
    uint32_t cpu_count;
    uint8_t cpu_lapic_ids[8];
} AcpiMadtInfo;

static bool acpi_checksum_ok(const uint8_t *ptr, size_t len) {
    uint8_t sum = 0U;
    for (size_t i = 0; i < len; i++) {
        sum = (uint8_t)(sum + ptr[i]);
    }
    return sum == 0U;
}

static bool acpi_sig_eq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

static const AcpiRsdp *acpi_scan_rsdp_range(uint32_t start, uint32_t end) {
    for (uint32_t addr = start; addr + 20U <= end; addr += 16U) {
        const AcpiRsdp *cand = (const AcpiRsdp *)(uintptr_t)addr;
        if (!acpi_sig_eq(cand->signature, "RSD PTR ", 8U)) {
            continue;
        }
        if (!acpi_checksum_ok((const uint8_t *)cand, 20U)) {
            continue;
        }
        if (cand->revision >= 2U) {
            if (cand->length < 36U || !acpi_checksum_ok((const uint8_t *)cand, cand->length)) {
                continue;
            }
        }
        return cand;
    }
    return nullptr;
}

static const AcpiRsdp *acpi_find_rsdp(void) {
    volatile uintptr_t bda_ebda_addr = 0x040EU;
    uint16_t ebda_seg = *(const volatile uint16_t *)bda_ebda_addr;
    uint32_t ebda_phys = ((uint32_t)ebda_seg) << 4;
    if (ebda_phys >= 0x80000U && ebda_phys < 0xA0000U) {
        const AcpiRsdp *r = acpi_scan_rsdp_range(ebda_phys, ebda_phys + 1024U);
        if (r != nullptr) {
            return r;
        }
    }
    return acpi_scan_rsdp_range(0x000E0000U, 0x00100000U);
}

static bool acpi_parse_madt(AcpiMadtInfo *out) {
    memset(out, 0, sizeof(*out));
    const AcpiRsdp *rsdp = acpi_find_rsdp();
    if (rsdp == nullptr || rsdp->rsdt_address == 0U || rsdp->rsdt_address >= 0x3FF00000U) {
        return false;
    }
    const AcpiSdtHeader *rsdt = (const AcpiSdtHeader *)(uintptr_t)rsdp->rsdt_address;
    if (!acpi_sig_eq(rsdt->signature, "RSDT", 4U) || rsdt->length < sizeof(AcpiSdtHeader) ||
        !acpi_checksum_ok((const uint8_t *)rsdt, rsdt->length)) {
        return false;
    }

    uint32_t entry_count = (rsdt->length - (uint32_t)sizeof(AcpiSdtHeader)) / 4U;
    const uint32_t *entries = (const uint32_t *)((const uint8_t *)rsdt + sizeof(AcpiSdtHeader));
    const AcpiSdtHeader *madt = nullptr;
    for (uint32_t i = 0; i < entry_count; i++) {
        uint32_t tbl_phys = entries[i];
        if (tbl_phys == 0U || tbl_phys >= 0x3FF00000U) {
            continue;
        }
        const AcpiSdtHeader *hdr = (const AcpiSdtHeader *)(uintptr_t)tbl_phys;
        if (acpi_sig_eq(hdr->signature, "APIC", 4U) && hdr->length >= sizeof(AcpiSdtHeader) + 8U &&
            acpi_checksum_ok((const uint8_t *)hdr, hdr->length)) {
            madt = hdr;
            break;
        }
    }
    if (madt == nullptr) {
        return false;
    }

    const uint8_t *base = (const uint8_t *)madt;
    uint32_t lapic_addr32 = 0U;
    memcpy(&lapic_addr32, base + sizeof(AcpiSdtHeader), sizeof(lapic_addr32));
    out->lapic_phys = (uint64_t)lapic_addr32;

    uint32_t off = (uint32_t)sizeof(AcpiSdtHeader) + 8U;
    while (off + 2U <= madt->length) {
        uint8_t rec_type = base[off];
        uint8_t rec_len = base[off + 1U];
        if (rec_len < 2U || off + rec_len > madt->length) {
            break;
        }
        if (rec_type == 0U && rec_len >= 8U) {
            uint8_t apic_id = base[off + 3U];
            uint32_t cpu_flags = 0U;
            memcpy(&cpu_flags, base + off + 4U, sizeof(cpu_flags));
            if ((cpu_flags & 3U) != 0U && out->cpu_count < 8U) {
                out->cpu_lapic_ids[out->cpu_count++] = apic_id;
            }
        } else if (rec_type == 1U && rec_len >= 12U && out->ioapic_phys == 0ULL) {
            out->ioapic_id = base[off + 2U];
            uint32_t io_addr32 = 0U;
            memcpy(&io_addr32, base + off + 4U, sizeof(io_addr32));
            out->ioapic_phys = (uint64_t)io_addr32;
        } else if (rec_type == 5U && rec_len >= 12U) {
            uint64_t lapic_override = 0ULL;
            memcpy(&lapic_override, base + off + 4U, sizeof(lapic_override));
            out->lapic_phys = lapic_override;
        }
        off += rec_len;
    }

    return out->lapic_phys != 0ULL && out->ioapic_phys != 0ULL && out->cpu_count >= 2U;
}

static inline uint32_t lapic_read(uint32_t reg) {
    return *(const volatile uint32_t *)(uintptr_t)((uint64_t)K12_LAPIC_VA + (uint64_t)reg);
}

static inline void lapic_write(uint32_t reg, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)((uint64_t)K12_LAPIC_VA + (uint64_t)reg) = val;
    (void)lapic_read(0x020U);
}

static inline uint32_t ioapic_read(uint32_t reg) {
    *(volatile uint32_t *)(uintptr_t)((uint64_t)K12_IOAPIC_VA + 0x00ULL) = reg;
    return *(const volatile uint32_t *)(uintptr_t)((uint64_t)K12_IOAPIC_VA + 0x10ULL);
}

static inline void ioapic_write(uint32_t reg, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)((uint64_t)K12_IOAPIC_VA + 0x00ULL) = reg;
    *(volatile uint32_t *)(uintptr_t)((uint64_t)K12_IOAPIC_VA + 0x10ULL) = val;
}

static void lapic_enable_local(void) {
    uint64_t apic_base = rdmsr(0x1BU);
    apic_base |= (1ULL << 11); /* IA32_APIC_BASE.Enable */
    wrmsr(0x1BU, apic_base);
    lapic_write(0x080U, 0U); /* TPR = 0: accept all priorities */
    lapic_write(0x0F0U, 0x100U | (uint32_t)K12_APIC_SPURIOUS_VEC); /* SVR: software enable + 0xFF */
}

static void lapic_timer_start(uint32_t init_count) {
    lapic_write(0x3E0U, 0x3U); /* Divide by 16 */
    lapic_write(0x320U, 0x20000U | (uint32_t)K12_APIC_TIMER_VEC); /* Periodic mode + vector 0x30 */
    lapic_write(0x380U, init_count);
}

static void lapic_timer_stop(void) {
    lapic_write(0x320U, 0x10000U | (uint32_t)K12_APIC_TIMER_VEC); /* Masked */
    lapic_write(0x380U, 0U);
}

void x86_64_apic_timer_handler(void) {
    uint32_t my_id = lapic_read(0x020U) >> 24;
    if (my_id == atomic_load_explicit(&g_bsp_lapic_id, memory_order_relaxed)) {
        atomic_fetch_add_explicit(&g_bsp_apic_ticks, 1ULL, memory_order_release);
    } else {
        atomic_fetch_add_explicit(&g_ap_apic_ticks, 1ULL, memory_order_release);
    }
    lapic_write(0x0B0U, 0U); /* Local APIC EOI */
}

static void lapic_wait_icr_idle(void) {
    for (uint32_t i = 0; i < 1000000U; i++) {
        if ((lapic_read(0x300U) & (1U << 12)) == 0U) {
            return;
        }
        __asm__ volatile("pause");
    }
}

static void lapic_send_init_ipi(uint8_t target_apic_id) {
    lapic_wait_icr_idle();
    lapic_write(0x310U, ((uint32_t)target_apic_id) << 24);
    lapic_write(0x300U, 0x00004500U); /* INIT, level assert, edge trigger */
    lapic_wait_icr_idle();
}

static void lapic_send_sipi(uint8_t target_apic_id, uint8_t vector_page) {
    lapic_wait_icr_idle();
    lapic_write(0x310U, ((uint32_t)target_apic_id) << 24);
    lapic_write(0x300U, 0x00004600U | (uint32_t)vector_page); /* Startup IPI */
    lapic_wait_icr_idle();
}

static void ap_gdt_tss_and_idt_init(void) {
    memset(&g_ap_tss, 0, sizeof(g_ap_tss));
    g_ap_tss.rsp[0] = (uint64_t)(uintptr_t)(g_ap_stack + sizeof(g_ap_stack));
    g_ap_tss.ist[0] = (uint64_t)(uintptr_t)(g_ap_ist1_stack + sizeof(g_ap_ist1_stack));
    g_ap_tss.iomap_base = (uint16_t)sizeof(g_ap_tss);

    uint64_t tss_base = (uint64_t)(uintptr_t)&g_ap_tss;
    uint64_t tss_limit = (uint64_t)(sizeof(g_ap_tss) - 1U);

    g_ap_gdt[0] = 0x0000000000000000ULL;
    g_ap_gdt[1] = 0x00AF9A000000FFFFULL;
    g_ap_gdt[2] = 0x00AF92000000FFFFULL;
    g_ap_gdt[3] = 0x00AFF2000000FFFFULL;
    g_ap_gdt[4] = 0x00AFFA000000FFFFULL;
    g_ap_gdt[5] = (tss_limit & 0xFFFFULL)
                | ((tss_base & 0xFFFFFFULL) << 16)
                | (0x89ULL << 40)
                | (((tss_limit >> 16) & 0xFULL) << 48)
                | (((tss_base >> 24) & 0xFFULL) << 56);
    g_ap_gdt[6] = (tss_base >> 32) & 0xFFFFFFFFULL;

    DescriptorTablePtr gdtr = {
        .limit = (uint16_t)(sizeof(g_ap_gdt) - 1U),
        .base = (uint64_t)(uintptr_t)g_ap_gdt,
    };
    hal_load_gdt_and_tss(&gdtr, 0x28U);

    DescriptorTablePtr idtr = {
        .limit = (uint16_t)(sizeof(g_idt) - 1U),
        .base = (uint64_t)(uintptr_t)g_idt,
    };
    __asm__ volatile("lidt (%0)" : : "r"(&idtr) : "memory");
}

void ap_entry(void) {
    ap_gdt_tss_and_idt_init();
    lapic_enable_local();

    uint32_t my_lapic = lapic_read(0x020U) >> 24;
    atomic_store_explicit(&g_ap_observed_lapic_id, my_lapic, memory_order_release);

    /* Start AP's own Local APIC periodic timer and enable interrupts. */
    lapic_timer_start(0x00080000U);
    __asm__ volatile("sti" : : : "memory");

    /* Signal BSP that AP (CPU 1) is fully online in 64-bit Long Mode. */
    atomic_store_explicit(&g_ap_online, 1U, memory_order_release);

    /* Phase A: Execute cross-core scheduled tasks dispatched by BSP. */
    for (uint32_t i = 0; i < (uint32_t)K12_TASKS_PER_CPU; i++) {
        while (atomic_load_explicit(&g_xcore_work_seq, memory_order_acquire) <= i) {
            __asm__ volatile("pause");
        }
        uint64_t tid = g_xcore_task_id[i];
        uint64_t payload = g_xcore_task_payload[i];
        uint64_t computed = payload ^ (((uint64_t)my_lapic + 1ULL) << 16);

        spin_lock(&g_smp_lock);
        (void)fermix_smp_complete_task(&g_smp, 1, tid, computed);
        spin_unlock(&g_smp_lock);

        atomic_store_explicit(&g_xcore_done_seq, i + 1U, memory_order_release);
    }

    /* Phase B: Cross-core O(1) CapTable generational revocation verification. */
    while (atomic_load_explicit(&g_cap_stage, memory_order_acquire) != 1U) {
        __asm__ volatile("pause");
    }
    int64_t pre_rc = fermix_cap_check(&g_smp_caps, g_cap_test_slot, g_cap_test_gen, 2U, 3U);
    atomic_store_explicit(&g_cap_ap_pre_rc, pre_rc, memory_order_release);
    atomic_store_explicit(&g_cap_stage, 2U, memory_order_release);

    while (atomic_load_explicit(&g_cap_stage, memory_order_acquire) != 3U) {
        __asm__ volatile("pause");
    }
    int64_t post_rc = fermix_cap_check(&g_smp_caps, g_cap_test_slot, g_cap_test_gen, 2U, 3U);
    atomic_store_explicit(&g_cap_ap_post_rc, post_rc, memory_order_release);
    atomic_store_explicit(&g_cap_stage, 4U, memory_order_release);

    /* Phase C: Ensure AP received real Local APIC Timer ticks before parking cleanly. */
    while (atomic_load_explicit(&g_ap_apic_ticks, memory_order_acquire) < 2ULL) {
        __asm__ volatile("hlt");
    }

    lapic_timer_stop();
    __asm__ volatile("cli" : : : "memory");
    atomic_store_explicit(&g_ap_done, 1U, memory_order_release);

    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

static void init_and_verify_k12_smp(void) {
    /* 1. Pure-Fermix K12 SmpState unit self-test. */
    int64_t unit_rc = fermix_smp_self_test();
    if (unit_rc != 0) {
        fermix_os_serial_write("[fermix-os] K12 SMP unit self-test failed rc=");
        serial_write_i64(unit_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K12 SMP unit self-test failed");
    }

    /* 2. Parse ACPI RSDP -> RSDT -> MADT (APIC). */
    AcpiMadtInfo madt;
    if (!acpi_parse_madt(&madt)) {
        fermix_os_panic("K12 ACPI RSDP/RSDT/MADT parse failed");
    }

    /* 3. Permanently disable legacy 8259 PIC (after K5/K6 PIT tests completed). */
    pic_mask_all();
    bool pic_masked = (inb(0x21) == 0xFFU) && (inb(0xA1) == 0xFFU);
    if (!pic_masked) {
        fermix_os_panic("K12 8259 PIC mask verification failed");
    }

    /* 4. Map LAPIC and IOAPIC MMIO pages in K3 VMM with PERM_MMIO_UC_NX (RW+PWT+PCD+NX). */
    if (fermix_vmm_map_4k(&g_vmm, (int64_t)K12_LAPIC_VA, (int64_t)madt.lapic_phys, 9) != 0 ||
        fermix_vmm_map_4k(&g_vmm, (int64_t)K12_IOAPIC_VA, (int64_t)madt.ioapic_phys, 9) != 0) {
        fermix_os_panic("K12 VMM LAPIC/IOAPIC UC+NX map failed");
    }
    invlpg_addr((uint64_t)K12_LAPIC_VA);
    invlpg_addr((uint64_t)K12_IOAPIC_VA);

    uint64_t lapic_pte = fermix_vmm_get_pte(&g_vmm, (int64_t)K12_LAPIC_VA);
    uint64_t ioapic_pte = fermix_vmm_get_pte(&g_vmm, (int64_t)K12_IOAPIC_VA);
    const uint64_t uc_nx_bits = (1ULL << 0) | (1ULL << 1) | (1ULL << 3) | (1ULL << 4) | (1ULL << 63);
    if ((lapic_pte & uc_nx_bits) != uc_nx_bits || (ioapic_pte & uc_nx_bits) != uc_nx_bits) {
        fermix_os_panic("K12 VMM LAPIC/IOAPIC UC+NX PTE flags mismatch");
    }

    /* 5. Initialize IOAPIC (verify version/max-redir and mask all redirection entries). */
    uint32_t ioapic_ver_reg = ioapic_read(0x01U);
    int64_t ioapic_ver = (int64_t)(ioapic_ver_reg & 0xFFU);
    int64_t ioapic_max_redir = (int64_t)(((ioapic_ver_reg >> 16) & 0xFFU) + 1U);
    if (ioapic_ver == 0 || ioapic_max_redir <= 0 || ioapic_max_redir > 240) {
        fermix_os_panic("K12 IOAPIC version/max_redir invalid");
    }
    for (int64_t r = 0; r < ioapic_max_redir; r++) {
        uint32_t lo_reg = 0x10U + (uint32_t)r * 2U;
        ioapic_write(lo_reg, 0x00010000U); /* Mask entry */
        ioapic_write(lo_reg + 1U, 0U);
    }

    /* 6. Enable BSP Local APIC and identify BSP + AP LAPIC IDs from MADT. */
    lapic_enable_local();
    uint32_t bsp_id = lapic_read(0x020U) >> 24;
    atomic_store_explicit(&g_bsp_lapic_id, bsp_id, memory_order_release);

    int32_t ap_target_id = -1;
    for (uint32_t i = 0; i < madt.cpu_count; i++) {
        if ((uint32_t)madt.cpu_lapic_ids[i] != bsp_id) {
            ap_target_id = (int32_t)madt.cpu_lapic_ids[i];
            break;
        }
    }
    if (ap_target_id < 0) {
        fermix_os_panic("K12 MADT did not report an AP CPU (is QEMU running with -smp 2?)");
    }

    if (fermix_smp_init(&g_smp, (int64_t)bsp_id) != 0 ||
        fermix_smp_record_acpi(&g_smp, 1, 1, ioapic_ver, ioapic_max_redir, (int64_t)madt.cpu_count) != 0) {
        fermix_os_panic("K12 SmpState init/ACPI record failed");
    }

    /* 7. Start BSP Local APIC Timer and verify real APIC timer ticks fire. */
    atomic_store_explicit(&g_bsp_apic_ticks, 0ULL, memory_order_release);
    atomic_store_explicit(&g_ap_apic_ticks, 0ULL, memory_order_release);
    lapic_timer_start(0x00080000U);
    __asm__ volatile("sti" : : : "memory");
    while (atomic_load_explicit(&g_bsp_apic_ticks, memory_order_acquire) < 2ULL) {
        __asm__ volatile("hlt");
    }

    /* 8. Stage 16->32->64-bit AP trampoline at physical 0x8000, flip to PERM_RX (strict W^X). */
    size_t tramp_len = (size_t)(ap_trampoline_end - ap_trampoline_start);
    if (tramp_len == 0U || tramp_len > 0x0E00U) {
        fermix_os_panic("K12 AP trampoline size out of bounds");
    }
    memset((void *)(uintptr_t)K12_TRAMP_PHYS, 0, 4096U);
    memcpy((void *)(uintptr_t)K12_TRAMP_PHYS, ap_trampoline_start, tramp_len);

    *(uint64_t *)(uintptr_t)K12_MAILBOX_CR3 = (uint64_t)fermix_vmm_cr3(&g_vmm);
    *(uint64_t *)(uintptr_t)K12_MAILBOX_STACK = (uint64_t)(uintptr_t)(g_ap_stack + sizeof(g_ap_stack));
    *(uint64_t *)(uintptr_t)K12_MAILBOX_ENTRY = (uint64_t)(uintptr_t)ap_entry;

    if (fermix_vmm_map_4k(&g_vmm, (int64_t)K12_TRAMP_PHYS, (int64_t)K12_TRAMP_PHYS, 1) != 0) {
        fermix_os_panic("K12 VMM trampoline RX remap failed");
    }
    invlpg_addr((uint64_t)K12_TRAMP_PHYS);

    /* 9. Reset cross-core sync state and bring AP online via INIT-SIPI-SIPI. */
    atomic_store_explicit(&g_ap_online, 0U, memory_order_release);
    atomic_store_explicit(&g_ap_done, 0U, memory_order_release);
    atomic_store_explicit(&g_xcore_work_seq, 0U, memory_order_release);
    atomic_store_explicit(&g_xcore_done_seq, 0U, memory_order_release);
    atomic_store_explicit(&g_cap_stage, 0U, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);

    lapic_send_init_ipi((uint8_t)ap_target_id);
    uint64_t t0 = atomic_load_explicit(&g_bsp_apic_ticks, memory_order_acquire);
    while (atomic_load_explicit(&g_bsp_apic_ticks, memory_order_acquire) < t0 + 2ULL) {
        __asm__ volatile("hlt");
    }

    lapic_send_sipi((uint8_t)ap_target_id, (uint8_t)(K12_TRAMP_PHYS >> 12));
    for (uint32_t wait = 0; wait < 2000000U; wait++) {
        if (atomic_load_explicit(&g_ap_online, memory_order_acquire) != 0U) {
            break;
        }
        __asm__ volatile("pause");
    }
    if (atomic_load_explicit(&g_ap_online, memory_order_acquire) == 0U) {
        lapic_send_sipi((uint8_t)ap_target_id, (uint8_t)(K12_TRAMP_PHYS >> 12));
        for (uint32_t wait = 0; wait < 10000000U; wait++) {
            if (atomic_load_explicit(&g_ap_online, memory_order_acquire) != 0U) {
                break;
            }
            __asm__ volatile("pause");
        }
    }
    if (atomic_load_explicit(&g_ap_online, memory_order_acquire) == 0U) {
        fermix_os_panic("K12 AP failed to come online after INIT-SIPI-SIPI");
    }

    uint32_t ap_id = atomic_load_explicit(&g_ap_observed_lapic_id, memory_order_acquire);
    if (ap_id != (uint32_t)ap_target_id) {
        fermix_os_panic("K12 AP observed LAPIC ID mismatch");
    }
    spin_lock(&g_smp_lock);
    int64_t online = fermix_smp_register_cpu(&g_smp, 1, (int64_t)ap_id);
    spin_unlock(&g_smp_lock);
    if (online != 2) {
        fermix_os_panic("K12 SmpState register AP failed");
    }

    /* 10. Cross-core scheduled task dispatch (4 on AP + 4 on BSP = 8 tasks). */
    for (uint32_t i = 0; i < (uint32_t)K12_TASKS_PER_CPU; i++) {
        uint64_t ap_tid = 100ULL + (uint64_t)i;
        uint64_t bsp_tid = 200ULL + (uint64_t)i;
        uint64_t payload = 0x4B313200ULL + (uint64_t)i;
        g_xcore_task_id[i] = ap_tid;
        g_xcore_task_payload[i] = payload;

        spin_lock(&g_smp_lock);
        (void)fermix_smp_dispatch_task(&g_smp, 1, ap_tid);
        (void)fermix_smp_dispatch_task(&g_smp, 0, bsp_tid);
        spin_unlock(&g_smp_lock);

        atomic_store_explicit(&g_xcore_work_seq, i + 1U, memory_order_release);

        /* Execute BSP's own task concurrently while AP processes its task. */
        spin_lock(&g_smp_lock);
        (void)fermix_smp_complete_task(&g_smp, 0, bsp_tid, payload ^ 0x10000ULL);
        spin_unlock(&g_smp_lock);

        while (atomic_load_explicit(&g_xcore_done_seq, memory_order_acquire) < i + 1U) {
            __asm__ volatile("pause");
        }
    }

    /* 11. Cross-core O(1) CapTable generational revocation handoff (BSP grants -> AP checks -> BSP revokes -> AP observes REVOKED). */
    fermix_cap_table_init(&g_smp_caps, 12, 1);
    g_cap_test_slot = fermix_cap_mint(&g_smp_caps, 2U, 0x534D5001ULL, 3U);
    if (g_cap_test_slot < 0) {
        fermix_os_panic("K12 CapTable mint failed");
    }
    g_cap_test_gen = fermix_cap_slot_gen(&g_smp_caps, g_cap_test_slot);
    if (fermix_smp_record_cap_grant(&g_smp, g_cap_test_slot, g_cap_test_gen) != 0) {
        fermix_os_panic("K12 SmpState cap grant record failed");
    }

    atomic_store_explicit(&g_cap_stage, 1U, memory_order_release);
    while (atomic_load_explicit(&g_cap_stage, memory_order_acquire) != 2U) {
        __asm__ volatile("pause");
    }

    int64_t revoke_rc = fermix_cap_revoke(&g_smp_caps, g_cap_test_slot);
    atomic_store_explicit(&g_cap_stage, 3U, memory_order_release);
    while (atomic_load_explicit(&g_cap_stage, memory_order_acquire) != 4U) {
        __asm__ volatile("pause");
    }

    int64_t ap_pre_rc = atomic_load_explicit(&g_cap_ap_pre_rc, memory_order_acquire);
    int64_t ap_post_rc = atomic_load_explicit(&g_cap_ap_post_rc, memory_order_acquire);
    if (fermix_smp_record_cap_revoke_check(&g_smp, ap_pre_rc, revoke_rc, ap_post_rc) != 0) {
        fermix_os_panic("K12 cross-core CapTable generational revocation verification failed");
    }

    /* 12. Wait for AP to finish APIC timer verification and park cleanly. */
    while (atomic_load_explicit(&g_ap_done, memory_order_acquire) == 0U) {
        __asm__ volatile("pause");
    }

    lapic_timer_stop();
    __asm__ volatile("cli" : : : "memory");

    /* Restore trampoline page 0x8000 back to RW+NX cleanly. */
    (void)fermix_vmm_map_4k(&g_vmm, (int64_t)K12_TRAMP_PHYS, (int64_t)K12_TRAMP_PHYS, 3);
    invlpg_addr((uint64_t)K12_TRAMP_PHYS);

    uint64_t bsp_ticks = atomic_load_explicit(&g_bsp_apic_ticks, memory_order_acquire);
    uint64_t ap_ticks = atomic_load_explicit(&g_ap_apic_ticks, memory_order_acquire);
    if (fermix_smp_record_ticks(&g_smp, 0, (int64_t)bsp_ticks) != 0 ||
        fermix_smp_record_ticks(&g_smp, 1, (int64_t)ap_ticks) != 0) {
        fermix_os_panic("K12 SmpState record APIC ticks failed");
    }

    int64_t verify_rc = fermix_smp_verify(&g_smp, 2, (int64_t)(K12_TASKS_PER_CPU * 2U));
    if (verify_rc != 0) {
        fermix_os_serial_write("[fermix-os] K12 SMP verify failed rc=");
        serial_write_i64(verify_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K12 SMP final verification failed");
    }

    fermix_os_serial_write("[fermix-os] K12 SMP ok | acpi_madt=1 pic_disabled=1 cpus=");
    serial_write_i64(fermix_smp_online_cpus(&g_smp));
    fermix_os_serial_write(" bsp_lapic=");
    serial_write_i64((int64_t)bsp_id);
    fermix_os_serial_write(" ap_lapic=");
    serial_write_i64((int64_t)ap_id);
    fermix_os_serial_write(" apic_ticks=");
    serial_write_i64(fermix_smp_total_apic_ticks(&g_smp));
    fermix_os_serial_write(" xcore_sched=");
    serial_write_i64(fermix_smp_total_sched_tasks(&g_smp));
    fermix_os_serial_write(" xcore_cap_revoke=1 PASS\n");
}

static void serial_write_hex8(uint8_t val) {
    static const char digits[] = "0123456789abcdef";
    serial_putc(digits[(val >> 4) & 0xFU]);
    serial_putc(digits[val & 0xFU]);
}

/* M4 · K13: Pure-Fermix VirtIO 1.0 modern network driver (`virtio_net.fmx`, PCI
 * 1af4:1041) + minimal Ethernet/ARP/IPv4/UDP stack dogfooding `fermix-wheels`
 * zero-alloc RFC 1035 DNS parser (`net_dns.fmx`).
 */
static void init_and_verify_k13_virtio_net(void) {
    int64_t self_rc = fermix_virtio_net_self_test();
    if (self_rc != 0) {
        fermix_os_serial_write("[fermix-os] K13 VIRTIO-NET self-test failed rc=");
        serial_write_i64(self_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K13 VIRTIO-NET self-test failed");
    }

    bool found = false;
    uint8_t ndev = 0;
    for (uint8_t dev = 0; dev < 32U; dev++) {
        uint16_t vendor = pci_read16(0U, dev, 0U, 0x00U);
        uint16_t device = pci_read16(0U, dev, 0U, 0x02U);
        if (vendor == 0x1AF4U && device == 0x1041U) {
            found = true;
            ndev = dev;
            break;
        }
    }
    if (!found) {
        fermix_os_panic("K13 VIRTIO-NET modern virtio-net-pci (1af4:1041) not found on PCI bus 0");
    }

    uint16_t pci_cmd = pci_read16(0U, ndev, 0U, 0x04U);
    pci_write16(0U, ndev, 0U, 0x04U, (uint16_t)(pci_cmd | 0x0006U));

    uint8_t common_bar = 0xFFU;
    uint32_t common_off = 0U;
    uint8_t notify_bar = 0xFFU;
    uint32_t notify_off = 0U;
    uint32_t notify_off_mul = 0U;
    uint8_t device_bar = 0xFFU;
    uint32_t device_off = 0U;

    uint8_t cap = pci_read8(0U, ndev, 0U, 0x34U);
    for (uint32_t step = 0; step < 64U && cap >= 0x40U; step++) {
        uint8_t cap_vndr = pci_read8(0U, ndev, 0U, cap);
        uint8_t cap_next = pci_read8(0U, ndev, 0U, (uint8_t)(cap + 1U));
        if (cap_vndr == 0x09U) {
            uint8_t cfg_type = pci_read8(0U, ndev, 0U, (uint8_t)(cap + 3U));
            uint8_t bar = pci_read8(0U, ndev, 0U, (uint8_t)(cap + 4U));
            uint32_t off = pci_read32(0U, ndev, 0U, (uint8_t)(cap + 8U));
            if (cfg_type == 1U && common_bar == 0xFFU) {
                common_bar = bar;
                common_off = off;
            } else if (cfg_type == 2U && notify_bar == 0xFFU) {
                notify_bar = bar;
                notify_off = off;
                notify_off_mul = pci_read32(0U, ndev, 0U, (uint8_t)(cap + 16U));
            } else if (cfg_type == 4U && device_bar == 0xFFU) {
                device_bar = bar;
                device_off = off;
            }
        }
        cap = cap_next;
    }

    if (common_bar == 0xFFU || notify_bar == 0xFFU || device_bar == 0xFFU ||
        common_bar != notify_bar || common_bar != device_bar) {
        fermix_os_panic("K13 VIRTIO-NET PCI capabilities incomplete or split across BARs");
    }

    uint64_t bar_pa = pci_read_bar_phys(0U, ndev, 0U, common_bar);
    if (bar_pa == 0ULL || (bar_pa & 0xFFFULL) != 0ULL) {
        fermix_os_panic("K13 VIRTIO-NET invalid MMIO BAR physical address");
    }

    uint32_t max_off = common_off;
    if (notify_off > max_off) {
        max_off = notify_off;
    }
    if (device_off > max_off) {
        max_off = device_off;
    }
    uint32_t mmio_pages = (max_off / 4096U) + 1U;
    if (mmio_pages > 8U) {
        fermix_os_panic("K13 VIRTIO-NET MMIO span exceeds 8-page window");
    }

    /* Map VirtIO-net PCI MMIO BAR into K3 VMM dynamic window [0x00430000, 0x00438000). */
    const int64_t net_mmio_va = 0x00430000LL;
    for (uint32_t p = 0; p < mmio_pages; p++) {
        int64_t va = net_mmio_va + (int64_t)p * 4096LL;
        int64_t pa = (int64_t)(bar_pa + (uint64_t)p * 4096ULL);
        if (fermix_vmm_map_4k(&g_vmm, va, pa, 3) != 0) {
            fermix_os_panic("K13 VIRTIO-NET VMM MMIO map failed");
        }
        invlpg_addr((uint64_t)va);
    }

    memset(g_virtio_net_rx_vq, 0, sizeof(g_virtio_net_rx_vq));
    memset(g_virtio_net_tx_vq, 0, sizeof(g_virtio_net_tx_vq));
    memset(g_virtio_net_rx_dma, 0, sizeof(g_virtio_net_rx_dma));
    memset(g_virtio_net_tx_dma, 0, sizeof(g_virtio_net_tx_dma));
    memset(&g_virtio_net, 0, sizeof(g_virtio_net));

    const uint32_t local_ip = 0x0A00020FU; /* 10.0.2.15 */
    const uint32_t gw_ip = 0x0A000202U;    /* 10.0.2.2 */
    int64_t init_rc = fermix_virtio_net_init(
        &g_virtio_net,
        (size_t)(net_mmio_va + (int64_t)common_off),
        (size_t)(net_mmio_va + (int64_t)notify_off),
        notify_off_mul,
        (size_t)(net_mmio_va + (int64_t)device_off),
        (size_t)(uintptr_t)g_virtio_net_rx_vq,
        (size_t)(uintptr_t)g_virtio_net_tx_vq,
        (size_t)(uintptr_t)g_virtio_net_rx_dma,
        (size_t)(uintptr_t)g_virtio_net_tx_dma,
        local_ip,
        gw_ip
    );
    if (init_rc != 0) {
        fermix_os_serial_write("[fermix-os] K13 VIRTIO-NET init failed rc=");
        serial_write_i64(init_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("K13 VIRTIO-NET init failed");
    }

    /* 1. ARP Request -> Wait for real ARP Reply over VirtIO-net RX ring. */
    memset(&g_k13_tx_frame, 0, sizeof(g_k13_tx_frame));
    memset(&g_k13_rx_frame, 0, sizeof(g_k13_rx_frame));
    if (fermix_net_build_arp_request(&g_virtio_net, &g_k13_tx_frame, gw_ip) != 60) {
        fermix_os_panic("K13 ARP request build failed");
    }
    int64_t arp_tx_rc = fermix_virtio_net_tx(&g_virtio_net, &g_k13_tx_frame);
    if (arp_tx_rc != 0) {
        fermix_os_panic("K13 ARP request TX failed");
    }
    bool got_arp = false;
    for (uint32_t tries = 0; tries < 8U; tries++) {
        int64_t rx_len = fermix_virtio_net_rx_poll(&g_virtio_net, &g_k13_rx_frame);
        if (rx_len > 0 && fermix_net_handle_arp_reply(&g_virtio_net, &g_k13_rx_frame) == 0) {
            got_arp = true;
            break;
        }
    }
    if (!got_arp || g_virtio_net.arp_resolved != 1U) {
        fermix_os_panic("K13 ARP reply RX/parse failed");
    }

    /* 2. Ethernet + IPv4 + UDP + RFC 1035 DNS Query ("fermix.os") -> RX & parse via net_dns.fmx. */
    const uint16_t dns_txid = 0x464DU;
    const uint16_t src_port = 53000U;
    memset(&g_k13_tx_frame, 0, sizeof(g_k13_tx_frame));
    if (fermix_net_build_udp_dns_query(&g_virtio_net, &g_k13_tx_frame, dns_txid, src_port, 53U) != 69) {
        fermix_os_panic("K13 UDP/DNS query build failed");
    }
    if (fermix_virtio_net_tx(&g_virtio_net, &g_k13_tx_frame) != 0) {
        fermix_os_panic("K13 UDP/DNS query TX failed");
    }

    uint32_t pay_off = 0U;
    uint32_t pay_len = 0U;
    bool got_udp = false;
    for (uint32_t tries = 0; tries < 8U; tries++) {
        memset(&g_k13_rx_frame, 0, sizeof(g_k13_rx_frame));
        int64_t rx_len = fermix_virtio_net_rx_poll(&g_virtio_net, &g_k13_rx_frame);
        if (rx_len > 0 &&
            fermix_net_extract_udp_payload(&g_k13_rx_frame, src_port, &pay_off, &pay_len) == 0) {
            got_udp = true;
            break;
        }
    }
    if (!got_udp || pay_len < 12U || (size_t)pay_off + (size_t)pay_len > sizeof(g_k13_rx_frame.data)) {
        fermix_os_panic("K13 UDP/DNS reply RX/checksum verification failed");
    }

    uint32_t resolved_ip = 0U;
    int64_t dns_rc = fermix_dns_resolve_a_record(
        g_k13_rx_frame.data + pay_off,
        (size_t)pay_len,
        dns_txid,
        &resolved_ip
    );
    if (dns_rc != 0 || resolved_ip != 0x0A00022AU) {
        fermix_os_serial_write("[fermix-os] K13 DNS parse failed rc=");
        serial_write_i64(dns_rc);
        fermix_os_serial_write(" ip=");
        serial_write_hex64((uint64_t)resolved_ip);
        fermix_os_serial_write("\n");
        fermix_os_panic("K13 RFC 1035 DNS resolution verification failed");
    }

    fermix_os_serial_write("[fermix-os] K13 VIRTIO-NET ok | pci=1af4:1041 mac=");
    for (size_t m = 0; m < 6U; m++) {
        if (m > 0U) {
            serial_putc(':');
        }
        serial_write_hex8(g_virtio_net.mac[m]);
    }
    fermix_os_serial_write(" arp=1 udp_csum=1 dns_a=");
    serial_write_hex64((uint64_t)resolved_ip);
    fermix_os_serial_write(" tx=");
    serial_write_i64((int64_t)g_virtio_net.tx_packets);
    fermix_os_serial_write(" rx=");
    serial_write_i64((int64_t)g_virtio_net.rx_packets);
    fermix_os_serial_write(" PASS\n");
}

static uint32_t hal_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void init_and_verify_p2_fmxpkg_assets(void) {
    fermix_vfs_assets_init(&g_assets_mnt);
    if (g_mb_assets_phys == 0ULL || g_mb_assets_size < 32ULL) {
        fermix_os_panic("P2 FMXPKG Multiboot module missing");
    }

    const uint8_t *pkg_ptr = (const uint8_t *)(uintptr_t)g_mb_assets_phys;
    size_t pkg_len = (size_t)g_mb_assets_size;

    FmxPkgHeader hdr = fmxpkg_validate_header(pkg_ptr, pkg_len);
    if (hdr.err != FmxPkgError_Ok) {
        fermix_os_serial_write("[fermix-os] P2 FMXPKG validate failed err=");
        serial_write_i64((int64_t)hdr.err);
        fermix_os_serial_write("\n");
        fermix_os_panic("P2 FMXPKG header/CRC32 validation failed");
    }

    const uint32_t ASSETS_DIR_ID = 3U;
    const uint32_t RIGHT_READ = 1U;
    const uint32_t RIGHT_WRITE = 2U;
    if (fermix_vfs_assets_mount(&g_assets_mnt, ASSETS_DIR_ID, g_mb_assets_phys, hdr.total_size,
                                hdr.entry_count, hdr.crc32, pkg_ptr, pkg_len) != 0) {
        fermix_os_panic("P2 VFS @assets mount failed");
    }

    static const uint8_t k_path_aa[] = "fonts/aa_noto_cjk15.bin";
    static const uint8_t k_path_zh[] = "fonts/zh16.bin";
    static const uint8_t k_path_bad[] = "../escape.bin";

    int64_t ro_deny = fermix_vfs_assets_authorize(
        &g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ | RIGHT_WRITE, RIGHT_WRITE,
        k_path_aa, sizeof(k_path_aa) - 1U);
    int64_t esc_deny = fermix_vfs_assets_authorize(
        &g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, RIGHT_READ,
        k_path_bad, sizeof(k_path_bad) - 1U);
    int64_t aa_auth = fermix_vfs_assets_authorize(
        &g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, RIGHT_READ,
        k_path_aa, sizeof(k_path_aa) - 1U);
    int64_t zh_auth = fermix_vfs_assets_authorize(
        &g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, RIGHT_READ,
        k_path_zh, sizeof(k_path_zh) - 1U);
    if (ro_deny >= 0 || esc_deny >= 0 || aa_auth != 0 || zh_auth != 0) {
        fermix_os_panic("P2 VFS @assets capability/confinement check failed");
    }

    VfsTextBuf list_out;
    int64_t listed = fermix_vfs_assets_list_dir(
        &g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, pkg_ptr, pkg_len, &list_out);
    if (listed != (int64_t)hdr.entry_count || list_out.len <= 0) {
        fermix_os_panic("P2 VFS @assets list_dir failed");
    }

    FmxPkgSliceBounds aa_b =
        fmxpkg_read_slice_bounds(pkg_ptr, pkg_len, k_path_aa, sizeof(k_path_aa) - 1U);
    FmxPkgSliceBounds zh_b =
        fmxpkg_read_slice_bounds(pkg_ptr, pkg_len, k_path_zh, sizeof(k_path_zh) - 1U);
    if (aa_b.err != FmxPkgError_Ok || aa_b.valid != 1 || aa_b.len < 24U ||
        zh_b.err != FmxPkgError_Ok || zh_b.valid != 1 || zh_b.len < 16U) {
        fermix_os_panic("P2 FMXPKG font slice lookup failed");
    }

    const uint8_t *aa_ptr = pkg_ptr + aa_b.offset;
    const uint8_t *zh_ptr = pkg_ptr + zh_b.offset;
    uint32_t aa_glyphs = hal_read_le32(aa_ptr + 8);
    uint32_t zh_glyphs = hal_read_le32(zh_ptr + 8);
    if (aa_ptr[0] != 'F' || aa_ptr[1] != 'M' || aa_ptr[2] != 'X' || aa_ptr[3] != 'A' ||
        zh_ptr[0] != 'F' || zh_ptr[1] != 'M' || zh_ptr[2] != 'X' || zh_ptr[3] != 'Z' ||
        aa_glyphs < 200U || zh_glyphs < 200U) {
        fermix_os_panic("P2 FMXPKG font binary magic/count invalid");
    }

    fermix_os_serial_write("[fermix-os] P2 FMXPKG @assets ok | source=multiboot entries=");
    serial_write_i64((int64_t)hdr.entry_count);
    fermix_os_serial_write(" aa_glyphs=");
    serial_write_i64((int64_t)aa_glyphs);
    fermix_os_serial_write(" zh16_glyphs=");
    serial_write_i64((int64_t)zh_glyphs);
    fermix_os_serial_write(" ro_cap=1 PASS\n");
}

static void init_and_verify_l1_elf64_exec(void) {
    if (g_mb_assets_phys == 0ULL || g_mb_assets_size < 32ULL) {
        fermix_os_panic("L1 EXEC @assets Multiboot module missing");
    }

    const uint8_t *pkg_ptr = (const uint8_t *)(uintptr_t)g_mb_assets_phys;
    size_t pkg_len = (size_t)g_mb_assets_size;
    static const uint8_t k_l1_bin_path[] = "bin/hello_l1.elf";
    const uint32_t ASSETS_DIR_ID = 3U;
    const uint32_t RIGHT_READ = 1U;

    /* 1. Authorize read-only capability access via vfs.fmx and locate zero-copy slice via fmxpkg.fmx. */
    if (fermix_vfs_assets_authorize(
            &g_assets_mnt, ASSETS_DIR_ID, RIGHT_READ, RIGHT_READ,
            k_l1_bin_path, sizeof(k_l1_bin_path) - 1U) != 0) {
        fermix_os_panic("L1 EXEC @assets capability authorization failed");
    }
    FmxPkgSliceBounds elf_b = fmxpkg_read_slice_bounds(
        pkg_ptr, pkg_len, k_l1_bin_path, sizeof(k_l1_bin_path) - 1U);
    if (elf_b.err != FmxPkgError_Ok || elf_b.valid != 1 ||
        elf_b.len < 64U || elf_b.len > sizeof(g_ring3_elf_img.bytes)) {
        fermix_os_panic("L1 EXEC bin/hello_l1.elf lookup failed in @assets");
    }

    memset(&g_ring3_elf_img, 0, sizeof(g_ring3_elf_img));
    memcpy(g_ring3_elf_img.bytes, pkg_ptr + elf_b.offset, (size_t)elf_b.len);
    g_ring3_elf_img.len = (int64_t)elf_b.len;

    /* 2. Validate & plan PT_LOAD segments with pure-Fermix elf64.fmx (strict W^X + user VA bounds). */
    Elf64MultiPlan multi;
    int64_t plan_rc = fermix_elf64_plan_static(&g_ring3_elf_img, &multi);
    if (plan_rc != 0 || multi.valid != 1 || multi.seg_count < 1 || multi.seg_count > 4) {
        fermix_os_serial_write("[fermix-os] L1 EXEC elf64 plan failed rc=");
        serial_write_i64(plan_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("L1 EXEC fermix_elf64_plan_static failed");
    }

    /* 3. Clone isolated Ring-3 CR3/PML4 (supervisor-only kernel [0, 1 GiB), userland >= 1 GiB). */
    int64_t kernel_cr3 = fermix_vmm_cr3(&g_vmm);
    int64_t l1_cr3 = (int64_t)(uintptr_t)&g_proc_vmm_a.entries[0];
    if (fermix_vmm_clone_kernel(&g_proc_vmm_a, &g_vmm, l1_cr3) != 0) {
        fermix_os_panic("L1 EXEC VMM clone_kernel failed");
    }

    int64_t mapped_pas[32];
    size_t mapped_count = 0U;
    for (int64_t s = 0; s < multi.seg_count; s++) {
        uint64_t seg_va = multi.seg_vaddr[s];
        uint64_t seg_off = multi.seg_offset[s];
        uint64_t seg_filesz = multi.seg_filesz[s];
        uint64_t seg_memsz = multi.seg_memsz[s];
        int64_t seg_perm = multi.seg_vmm_perm[s];
        if (seg_va < 0x40000000ULL || seg_perm < 5 || seg_perm > 7) {
            fermix_os_panic("L1 EXEC segment VA or W^X perm invalid");
        }
        uint64_t num_pages = (seg_memsz + 4095ULL) / 4096ULL;
        for (uint64_t p = 0; p < num_pages; p++) {
            if (mapped_count >= 32U) {
                fermix_os_panic("L1 EXEC segment page count exceeded");
            }
            int64_t pa = fermix_pmm_alloc(&g_pmm);
            if (pa <= 0) {
                fermix_os_panic("L1 EXEC PMM frame alloc failed");
            }
            mapped_pas[mapped_count++] = pa;

            uint64_t page_off = p * 4096ULL;
            if (page_off < seg_filesz) {
                uint64_t rem = seg_filesz - page_off;
                size_t copy_len = (rem < 4096ULL) ? (size_t)rem : 4096U;
                k10_copy_to_phys_frame(
                    pa, g_ring3_elf_img.bytes + seg_off + page_off, copy_len);
            } else {
                k10_copy_to_phys_frame(pa, nullptr, 0U);
            }

            uint64_t page_va = seg_va + page_off;
            if (fermix_vmm_map_4k(&g_proc_vmm_a, (int64_t)page_va, pa, seg_perm) != 0) {
                fermix_os_panic("L1 EXEC VMM map segment page failed");
            }
            uint64_t pte = fermix_vmm_get_pte(&g_proc_vmm_a, (int64_t)page_va);
            uint64_t nx_bit = 1ULL << 63;
            if ((pte & 1ULL) == 0ULL || (pte & 4ULL) == 0ULL ||
                ((pte & 2ULL) != 0ULL && (pte & nx_bit) == 0ULL)) {
                fermix_os_panic("L1 EXEC VMM W^X PTE invariant failed");
            }
        }
    }

    /* Map isolated Ring-3 RW+NX stack page above a 4 KiB unmapped guard page. */
    uint64_t user_stack_va = ((multi.max_vaddr + 4095ULL) & ~4095ULL) + 0x1000ULL;
    uint64_t user_rsp_top = user_stack_va + 4080ULL;
    int64_t stack_pa = fermix_pmm_alloc(&g_pmm);
    if (stack_pa <= 0) {
        fermix_os_panic("L1 EXEC PMM stack frame alloc failed");
    }
    k10_copy_to_phys_frame(stack_pa, nullptr, 0U);
    if (fermix_vmm_map_4k(&g_proc_vmm_a, (int64_t)user_stack_va, stack_pa, 7) != 0) {
        fermix_os_panic("L1 EXEC VMM map user stack failed");
    }

    /* 4. Spawn process in ProcessManager (zero ambient caps), switch CR3, and enter Ring-3. */
    int64_t l1_pid = fermix_proc_spawn(
        &g_proc_mgr, 0, 1, l1_cr3, multi.entry_va, user_rsp_top, 1);
    if (l1_pid <= 0 || fermix_proc_cap_count(&g_proc_mgr, l1_pid) != 0) {
        fermix_os_panic("L1 EXEC fermix_proc_spawn failed");
    }
    if (fermix_proc_switch(&g_proc_mgr, l1_pid) != l1_cr3) {
        fermix_os_panic("L1 EXEC fermix_proc_switch failed");
    }

    g_l1_stdout_len = 0U;
    memset(g_l1_stdout_buf, 0, sizeof(g_l1_stdout_buf));
    g_l1_exec_active = true;
    g_syscall_stack_top = (uint64_t)(uintptr_t)(g_syscall_stack + sizeof(g_syscall_stack));
    g_syscall_count = 0ULL;

    write_cr3((uint64_t)l1_cr3);
    int64_t exit_code = hal_enter_ring3(multi.entry_va, user_rsp_top);
    write_cr3((uint64_t)kernel_cr3);
    g_l1_exec_active = false;

    /* 5. Reap process via pure-Fermix proc.fmx and release all userland PMM frames. */
    if (fermix_proc_exit(&g_proc_mgr, l1_pid, exit_code) != 0) {
        fermix_os_panic("L1 EXEC fermix_proc_exit failed");
    }
    if (fermix_proc_switch(&g_proc_mgr, 0) != kernel_cr3) {
        fermix_os_panic("L1 EXEC switch back to kernel PID 0 failed");
    }
    int64_t reaped_status = -1;
    if (fermix_proc_wait(&g_proc_mgr, 0, l1_pid, &reaped_status) != 0) {
        fermix_os_panic("L1 EXEC fermix_proc_wait failed");
    }
    for (size_t i = 0U; i < mapped_count; i++) {
        (void)fermix_pmm_free(&g_pmm, mapped_pas[i]);
    }
    (void)fermix_pmm_free(&g_pmm, stack_pa);

    static const uint8_t k_expected_stdout[] = "hello from Fermix OS L1 Ring-3 ELF64\n";
    const size_t expected_len = sizeof(k_expected_stdout) - 1U;
    bool stdout_ok = (g_l1_stdout_len == expected_len);
    for (size_t i = 0U; stdout_ok && i < expected_len; i++) {
        if (g_l1_stdout_buf[i] != k_expected_stdout[i]) {
            stdout_ok = false;
        }
    }
    if (reaped_status != 0 || g_syscall_count != 2ULL || !stdout_ok) {
        fermix_os_serial_write("[fermix-os] L1 EXEC mismatch exit=");
        serial_write_i64(reaped_status);
        fermix_os_serial_write(" syscalls=");
        serial_write_i64((int64_t)g_syscall_count);
        fermix_os_serial_write(" stdout_len=");
        serial_write_i64((int64_t)g_l1_stdout_len);
        fermix_os_serial_write("\n");
        fermix_os_panic("L1 EXEC Ring-3 verification failed");
    }

    fermix_os_serial_write("[fermix-os] L1 EXEC ok | bin=bin/hello_l1.elf wx=1 ring3=1 exit=");
    serial_write_i64(reaped_status);
    fermix_os_serial_write(" PASS\n");
}

void kentry_x86_64(uint32_t mb_magic, uint32_t mb_info_addr) {
    serial_init();
    fermix_os_serial_write("[fermix-os] x86_64 long mode active\n");

    /* K1: 64-bit GDT/TSS & IDT exception handling + controlled fault verification */
    gdt_tss_init();
    idt_init();
    if (!run_k1_exception_tests()) {
        fermix_os_panic("K1 GDT/TSS/IDT controlled exception test failed");
    }
    fermix_os_serial_write("[fermix-os] K1 GDT/TSS/IDT ok | #DE=0 #UD=6 PASS\n");

    /* K2: Multiboot1 memory map parsing + pure-Fermix real PMM */
    init_k2_pmm_from_multiboot(mb_magic, mb_info_addr);

    /* K3: Pure-Fermix 4-level VMM page tables + W^X CR3 switch + #PF verification */
    init_and_verify_k3_vmm();

    /* K4: Pure-Fermix slab + coalescing block kernel heap allocator */
    init_and_verify_k4_heap();

    /* K5: 8259 PIC + PIT timer IRQ0 + pure-Fermix multi-kernel-thread round-robin scheduler */
    init_and_verify_k5_sched();

    /* K6: Pure-Fermix lock-free SPSC ring buffer across K5 PIT producer/consumer threads */
    init_and_verify_k6_spsc();

    /* K6: Pure-Fermix VirtIO 1.0 modern block driver (bitfields + typed MMIO + SPSC) */
    init_and_verify_k6_virtio();

    /* K8 + #11 C1-C4: Pure Capability Kernel + ELF64 W^X Loader + Ring-3 syscall/sysret */
    init_and_verify_k8_ring3_and_caps();

    /* K9 + #11 D1-D3: "FMX1" Resilient ABI Live Driver Hot-Upgrade + 3-Domain IsolationDomain */
    init_and_verify_k9_hot_upgrade();

    /* M4 · K10: Per-process independent CR3/PML4 + pure-Fermix multi-process lifecycle */
    init_and_verify_k10_proc();

    /* M4 · K11: Capability-only VFS + persistent VirtIO-blk FS + capability Shell */
    init_and_verify_k11_vfs_and_shell();

    /* M4 · K12: ACPI/MADT + Local APIC / IOAPIC / APIC Timer + INIT-SIPI-SIPI True SMP */
    init_and_verify_k12_smp();

    /* M4 · K13: Pure-Fermix VirtIO-net + Ethernet/ARP/IPv4/UDP + fermix-wheels DNS */
    init_and_verify_k13_virtio_net();

    /* Issue #27 · P1: Pure-Fermix arch-independent FMXPKG v1 zero-copy parser self-test */
    int64_t fmxpkg_rc = fermix_fmxpkg_self_test();
    if (fmxpkg_rc != 0) {
        fermix_os_serial_write("[fermix-os] P1 FMXPKG self_test FAILED rc=");
        serial_write_i64(fmxpkg_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("P1 FMXPKG zero-copy parser self-test failed");
    }
    fermix_os_serial_write("[fermix-os] P1 FMXPKG ok | self_test=1 PASS\n");

    /* Issue #20 · D2: Pure-Fermix top-bar panel service self-test */
    int64_t panel_rc = fermix_panel_self_test();
    if (panel_rc != 0) {
        fermix_os_serial_write("[fermix-os] D2 PANEL self_test FAILED rc=");
        serial_write_i64(panel_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("D2 PANEL self-test failed");
    }
    fermix_os_serial_write("[fermix-os] D2 PANEL ok | tabs=8 launchers=4 hit_test=1 telemetry=4P4LPE PASS\n");

    /* Issue #20 · D2: Pure-Fermix windowed UTF-8 capability terminal self-test */
    int64_t term_rc = fermix_terminal_self_test();
    if (term_rc != 0) {
        fermix_os_serial_write("[fermix-os] D2 TERMINAL self_test FAILED rc=");
        serial_write_i64(term_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("D2 TERMINAL self-test failed");
    }
    fermix_os_serial_write("[fermix-os] D2 TERMINAL ok | viewports=2 utf8_bs=1 scrollback=64 cap_cmds=5 no_root=1 PASS\n");

    /* Issue #23 · L1: Pure-Fermix static ELF64 validator & multi-segment planner self-test */
    int64_t elf64_st_rc = fermix_elf64_self_test();
    if (elf64_st_rc != 0) {
        fermix_os_serial_write("[fermix-os] L1 ELF64 self_test FAILED rc=");
        serial_write_i64(elf64_st_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("L1 ELF64 self-test failed");
    }
    fermix_os_serial_write("[fermix-os] L1 ELF64 ok | et_exec=1 et_dyn=1 wx_reject=1 user_va=1 phdr_oob=1 PASS\n");

    /* Issue #23 · L3: Pure-Fermix zero-copy Host-Bridge IPC state machine self-test */
    int64_t bridge_rc = fermix_host_bridge_self_test();
    if (bridge_rc != 0) {
        fermix_os_serial_write("[fermix-os] L3 HOST_BRIDGE self_test FAILED rc=");
        serial_write_i64(bridge_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("L3 HOST_BRIDGE self-test failed");
    }
    fermix_os_serial_write("[fermix-os] L3 HOST_BRIDGE ok | guests=2 cap_gate=1 no_root=1 crc32=1 revoke=1 PASS\n");

    /* Issue #20 · D3: Pure-Fermix Thunar-style capability graphical file manager self-test */
    int64_t filer_rc = fermix_filer_self_test();
    if (filer_rc != 0) {
        fermix_os_serial_write("[fermix-os] D3 FILER self_test FAILED rc=");
        serial_write_i64(filer_rc);
        fermix_os_serial_write("\n");
        fermix_os_panic("D3 FILER self-test failed");
    }
    fermix_os_serial_write("[fermix-os] D3 FILER ok | caps=4 ro_dual=1 no_root=1 traversal_deny=1 tmp_rw=1 PASS\n");

    /* Issue #27 · P2: Unified Multiboot (ptr, len) slice -> fmxpkg.fmx + vfs.fmx `@assets` */
    init_and_verify_p2_fmxpkg_assets();

    /* Issue #23 · L1: End-to-end static ELF64 load from @assets -> elf64.fmx -> Ring-3 exec -> reap */
    init_and_verify_l1_elf64_exec();

    /* M0 baseline pure-Fermix entry point verification */
    int64_t total_frames = fermix_os_total_frames();
    int64_t result = fermix_kmain();

    if (result == 0x464D5830LL) {
        fermix_os_serial_write("[fermix-os] M1 ok | K1=IDT K2=PMM K3=VMM K4=HEAP PASS\n");
        fermix_os_serial_write("[fermix-os] M2 ok | K5=SCHED K6=SPSC+VIRTIO K7=FREESTANDING PASS\n");
        fermix_os_serial_write("[fermix-os] M3 ok | K8=RING3+SYSCALL+ELF64 K9=FMX1_HOT_UPGRADE CAP=PURE_CAP+DOMAINS PASS\n");
        fermix_os_serial_write("[fermix-os] M4 ok | K10=PROC K11=VFS+SHELL K12=SMP K13=VIRTIO-NET+DNS PASS\n");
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
