/* Fermix OS UEFI x86_64 — Real-Hardware & QEMU xHCI USB 3.x + Composite HID Driver.
 * Zero libc, 100% RAM-only DMA pool (< 4 GiB), bounded timeouts everywhere.
 */
#include "xhci.h"
#include "uefi_types.h"

#define PCI_CONFIG_ADDR 0x0CF8U
#define PCI_CONFIG_DATA 0x0CFCU

/* xHCI TRB Types */
#define TRB_NORMAL        1U
#define TRB_SETUP_STAGE   2U
#define TRB_DATA_STAGE    3U
#define TRB_STATUS_STAGE  4U
#define TRB_LINK          6U
#define TRB_ENABLE_SLOT   9U
#define TRB_ADDR_DEVICE   11U
#define TRB_CONFIG_EP     12U
#define TRB_EVAL_CTX      13U
#define TRB_TRANSFER_EVT  32U
#define TRB_CMD_COMPLETE  33U

#define CMD_RING_TRBS 256U
#define EVT_RING_TRBS 256U
#define XFER_RING_TRBS 64U

typedef struct __attribute__((packed, aligned(16))) {
    uint64_t param;
    uint32_t status;
    uint32_t control;
} XhciTrb;

typedef struct __attribute__((packed, aligned(16))) {
    uint64_t ring_base;
    uint32_t ring_size;
    uint32_t rsvd;
} XhciErstEntry;

typedef struct {
    XhciTrb *trbs;
    uint32_t enq;
    uint32_t pcs;
    uint32_t cap;
} XhciRing;

typedef struct {
    int active;
    uint8_t slot_id;
    uint8_t dci;
    uint16_t mps;
    XhciRing ring;
    uint8_t *buf;
} XhciHidEndpoint;

static XhciInfo g_info;
static uintptr_t g_cap_base;
static uintptr_t g_op_base;
static uintptr_t g_rt_base;
static uintptr_t g_db_base;
static uint32_t g_ctx_sz;

static uint64_t *g_dcbaa;
static XhciRing g_cmd_ring;
static XhciTrb *g_evt_ring;
static uint32_t g_evt_deq;
static uint32_t g_evt_ccs;

static XhciHidEndpoint g_mouse_ep;
static XhciHidEndpoint g_kbd_ep;

/* PCI Configuration Space helpers (CF8/CFC) */
static uint32_t pci_r32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off) {
    uint32_t addr = 0x80000000U | ((uint32_t)bus << 16) | ((uint32_t)dev << 11) |
                    ((uint32_t)func << 8) | ((uint32_t)off & 0xFCU);
    uefi_outl(PCI_CONFIG_ADDR, addr);
    return uefi_inl(PCI_CONFIG_DATA);
}

static void pci_w32(uint8_t bus, uint8_t dev, uint8_t func, uint8_t off, uint32_t val) {
    uint32_t addr = 0x80000000U | ((uint32_t)bus << 16) | ((uint32_t)dev << 11) |
                    ((uint32_t)func << 8) | ((uint32_t)off & 0xFCU);
    uefi_outl(PCI_CONFIG_ADDR, addr);
    uefi_outl(PCI_CONFIG_DATA, val);
}

static void ring_init(XhciRing *r, uint32_t cap) {
    r->trbs = (XhciTrb *)uefi_dma_alloc((size_t)cap * sizeof(XhciTrb), 64);
    r->enq = 0;
    r->pcs = 1;
    r->cap = cap;
    /* Place Link TRB in final slot pointing back to trbs[0] with Toggle Cycle. */
    r->trbs[cap - 1].param = (uint64_t)(uintptr_t)r->trbs;
    r->trbs[cap - 1].status = 0;
    r->trbs[cap - 1].control = (TRB_LINK << 10) | (1U << 1);
}

static uint64_t ring_push(XhciRing *r, uint64_t param, uint32_t status, uint32_t control) {
    uint32_t idx = r->enq;
    XhciTrb *t = &r->trbs[idx];
    t->param = param;
    t->status = status;
    uefi_mb();
    t->control = (control & ~1U) | (r->pcs & 1U);
    uefi_mb();

    r->enq++;
    if (r->enq >= r->cap - 1) {
        XhciTrb *link = &r->trbs[r->cap - 1];
        link->param = (uint64_t)(uintptr_t)r->trbs;
        link->status = 0;
        uefi_mb();
        link->control = (TRB_LINK << 10) | (1U << 1) | (r->pcs & 1U);
        uefi_mb();
        r->enq = 0;
        r->pcs ^= 1U;
    }
    return (uint64_t)(uintptr_t)t;
}

static void ring_doorbell(uint8_t slot_id, uint32_t target) {
    uefi_mb();
    uefi_mmio_w32(g_db_base + (uintptr_t)slot_id * 4U, target);
}

static void evt_advance(void) {
    g_evt_deq++;
    if (g_evt_deq >= EVT_RING_TRBS) {
        g_evt_deq = 0;
        g_evt_ccs ^= 1U;
    }
    uint64_t erdp = (uint64_t)(uintptr_t)&g_evt_ring[g_evt_deq];
    uefi_mmio_w64(g_rt_base + 0x20U + 0x18U, erdp | (1ULL << 3));
}

static int wait_event(uint32_t wanted_type, uint64_t wanted_trb_ptr, uint32_t *out_cc,
                      uint8_t *out_slot, uint32_t timeout_us) {
    for (uint32_t elapsed = 0; elapsed < timeout_us; elapsed += 100U) {
        XhciTrb *e = &g_evt_ring[g_evt_deq];
        uint32_t ctrl = e->control;
        if ((ctrl & 1U) == g_evt_ccs) {
            uint32_t type = (ctrl >> 10) & 0x3FU;
            uint32_t cc = (e->status >> 24) & 0xFFU;
            uint8_t slot = (uint8_t)((ctrl >> 24) & 0xFFU);
            uint64_t ptr = e->param;
            g_info.events_processed++;
            evt_advance();
            if (type == wanted_type && (wanted_trb_ptr == 0 || ptr == wanted_trb_ptr)) {
                if (out_cc) *out_cc = cc;
                if (out_slot) *out_slot = slot;
                return 0;
            }
            continue;
        }
        uefi_delay_us(100);
    }
    return -1;
}

static int send_cmd(uint64_t param, uint32_t status, uint32_t control, uint32_t *out_cc,
                    uint8_t *out_slot) {
    uint64_t trb_ptr = ring_push(&g_cmd_ring, param, status, control);
    ring_doorbell(0, 0);
    return wait_event(TRB_CMD_COMPLETE, trb_ptr, out_cc, out_slot, 250000U);
}

static int ep0_control_xfer(uint8_t slot_id, XhciRing *ep0, uint8_t bmReqType, uint8_t bRequest,
                            uint16_t wValue, uint16_t wIndex, uint16_t wLength, void *data_buf) {
    uint64_t setup = (uint64_t)bmReqType | ((uint64_t)bRequest << 8) | ((uint64_t)wValue << 16) |
                     ((uint64_t)wIndex << 32) | ((uint64_t)wLength << 48);
    uint32_t trt = 0U;
    if (wLength > 0) {
        trt = (bmReqType & 0x80U) ? 3U : 2U; /* 3=IN data stage, 2=OUT data stage */
    }
    /* Setup Stage TRB: IDT=1 (bit 6), Transfer Length=8 */
    ring_push(ep0, setup, 8U, (TRB_SETUP_STAGE << 10) | (1U << 6) | (trt << 16));

    if (wLength > 0 && data_buf != NULL) {
        uint32_t dir_in = (bmReqType & 0x80U) ? (1U << 16) : 0U;
        ring_push(ep0, (uint64_t)(uintptr_t)data_buf, (uint32_t)wLength,
                  (TRB_DATA_STAGE << 10) | dir_in);
    }

    /* Status Stage TRB: direction opposite of data stage (or IN if no data), IOC=1 (bit 5) */
    uint32_t status_dir = (wLength > 0 && (bmReqType & 0x80U)) ? 0U : (1U << 16);
    uint64_t status_ptr = ring_push(ep0, 0, 0, (TRB_STATUS_STAGE << 10) | status_dir | (1U << 5));

    ring_doorbell(slot_id, 1U); /* DCI 1 = EP0 */
    uint32_t cc = 0;
    if (wait_event(TRB_TRANSFER_EVT, status_ptr, &cc, NULL, 250000U) != 0) {
        return -1;
    }
    return (cc == 1U || cc == 13U) ? 0 : -(int)cc;
}

static uint32_t calc_xhci_interval(uint32_t speed, uint8_t bInterval) {
    if (speed == 3U || speed >= 4U) {
        uint32_t v = (bInterval > 0) ? (uint32_t)(bInterval - 1U) : 3U;
        if (v > 15U) v = 15U;
        return v;
    }
    /* LS/FS: bInterval is in 1ms frames -> convert to 125us exponent (3..10). */
    uint32_t uf = (bInterval > 0 ? (uint32_t)bInterval : 10U) * 8U;
    uint32_t exp = 3U;
    while (exp < 10U && (1U << (exp + 1U)) <= uf) {
        exp++;
    }
    return exp;
}

static void queue_hid_trb(XhciHidEndpoint *ep) {
    if (!ep->active) return;
    uint32_t len = ep->mps;
    if (len == 0 || len > 64U) len = 8U;
    /* Normal TRB: IOC=1 (bit 5) | ISP=1 (bit 2) */
    ring_push(&ep->ring, (uint64_t)(uintptr_t)ep->buf, len,
              (TRB_NORMAL << 10) | (1U << 5) | (1U << 2));
    ring_doorbell(ep->slot_id, ep->dci);
}

static void enumerate_port(uint32_t port_num, uint32_t speed) {
    uint32_t cc = 0;
    uint8_t slot_id = 0;
    if (send_cmd(0, 0, (TRB_ENABLE_SLOT << 10), &cc, &slot_id) != 0 || cc != 1U || slot_id == 0) {
        return;
    }

    /* Output Device Context: 32 entries * ctx_sz */
    uint8_t *dev_ctx = (uint8_t *)uefi_dma_alloc(32U * g_ctx_sz, 64);
    g_dcbaa[slot_id] = (uint64_t)(uintptr_t)dev_ctx;

    /* Input Context: 33 entries * ctx_sz (Input Control + Slot + 31 EPs) */
    uint8_t *in_ctx = (uint8_t *)uefi_dma_alloc(33U * g_ctx_sz, 64);
    uint32_t *icc = (uint32_t *)in_ctx;
    uint32_t *slot_ctx = (uint32_t *)(in_ctx + g_ctx_sz);
    uint32_t *ep0_ctx = (uint32_t *)(in_ctx + 2U * g_ctx_sz);

    XhciRing ep0_ring;
    ring_init(&ep0_ring, XFER_RING_TRBS);

    uint32_t ep0_mps = 8U;
    if (speed == 3U) ep0_mps = 64U;
    else if (speed >= 4U) ep0_mps = 512U;

    icc[0] = 0U;
    icc[1] = (1U << 0) | (1U << 1); /* A0 (Slot) + A1 (EP0) */

    slot_ctx[0] = (1U << 27) | ((speed & 0xFU) << 20); /* ContextEntries=1, Speed */
    slot_ctx[1] = ((port_num & 0xFFU) << 16);          /* RootHubPortNumber */

    ep0_ctx[1] = (ep0_mps << 16) | (4U << 3) | (3U << 1); /* Control EP, CErr=3 */
    uint64_t deq = (uint64_t)(uintptr_t)ep0_ring.trbs | 1ULL;
    ep0_ctx[2] = (uint32_t)(deq & 0xFFFFFFFFU);
    ep0_ctx[3] = (uint32_t)(deq >> 32);
    ep0_ctx[4] = 8U; /* Average TRB Length */

    if (send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                 (TRB_ADDR_DEVICE << 10) | ((uint32_t)slot_id << 24), &cc, NULL) != 0 ||
        cc != 1U) {
        return;
    }

    /* Read Device Descriptor (first 8 bytes, then full 18 bytes) */
    uint8_t *desc_buf = (uint8_t *)uefi_dma_alloc(512, 64);
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0100U, 0U, 8U, desc_buf) != 0) {
        return;
    }
    uint32_t real_mps = desc_buf[7];
    if (speed == 1U && real_mps >= 8U && real_mps <= 64U && real_mps != ep0_mps) {
        uefi_memzero(in_ctx, 33U * g_ctx_sz);
        icc[1] = (1U << 1); /* A1 (EP0) */
        ep0_ctx[1] = (real_mps << 16) | (4U << 3) | (3U << 1);
        (void)send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                       (TRB_EVAL_CTX << 10) | ((uint32_t)slot_id << 24), &cc, NULL);
    }

    uint16_t vid = 0;
    uint16_t pid = 0;
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0100U, 0U, 18U, desc_buf) == 0) {
        vid = (uint16_t)desc_buf[8] | ((uint16_t)desc_buf[9] << 8);
        pid = (uint16_t)desc_buf[10] | ((uint16_t)desc_buf[11] << 8);
    }

    /* Read Configuration Descriptor header (9 bytes), then full descriptor (up to 512 bytes) */
    uefi_memzero(desc_buf, 512);
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0200U, 0U, 9U, desc_buf) != 0) {
        return;
    }
    uint16_t total_len = (uint16_t)desc_buf[2] | ((uint16_t)desc_buf[3] << 8);
    uint8_t cfg_val = desc_buf[5];
    if (total_len < 9U) return;
    if (total_len > 512U) total_len = 512U;
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0200U, 0U, total_len, desc_buf) != 0) {
        return;
    }

    /* Walk ALL interfaces in composite USB device looking for HID Mouse (proto=2) & Kbd (proto=1) */
    int found_mouse = 0;
    uint8_t m_iface = 0, m_ep_addr = 0, m_interval = 10;
    uint16_t m_mps = 8;

    int found_kbd = 0;
    uint8_t k_iface = 0, k_ep_addr = 0, k_interval = 10;
    uint16_t k_mps = 8;

    int cur_kind = 0; /* 0=none, 1=kbd, 2=mouse */
    uint8_t cur_iface = 0;
    uint16_t pos = 0;
    while (pos + 2U <= total_len) {
        uint8_t dlen = desc_buf[pos];
        uint8_t dtype = desc_buf[pos + 1U];
        if (dlen < 2U || pos + dlen > total_len) break;

        if (dtype == 4U && dlen >= 9U) {
            /* Interface Descriptor */
            uint8_t if_num = desc_buf[pos + 2U];
            uint8_t if_cls = desc_buf[pos + 5U];
            uint8_t if_proto = desc_buf[pos + 7U];
            cur_kind = 0;
            cur_iface = if_num;
            if (if_cls == 3U && if_proto == 2U && !found_mouse && !g_mouse_ep.active) {
                cur_kind = 2;
            } else if (if_cls == 3U && if_proto == 1U && !found_kbd && !g_kbd_ep.active) {
                cur_kind = 1;
            }
        } else if (dtype == 5U && dlen >= 7U && cur_kind != 0) {
            /* Endpoint Descriptor */
            uint8_t ep_addr = desc_buf[pos + 2U];
            uint8_t ep_attr = desc_buf[pos + 3U];
            uint16_t ep_mps = (uint16_t)desc_buf[pos + 4U] | ((uint16_t)desc_buf[pos + 5U] << 8);
            uint8_t ep_int = desc_buf[pos + 6U];
            if ((ep_addr & 0x80U) != 0 && (ep_attr & 3U) == 3U) {
                if (cur_kind == 2 && !found_mouse) {
                    found_mouse = 1;
                    m_iface = cur_iface;
                    m_ep_addr = ep_addr;
                    m_mps = ep_mps > 0 ? ep_mps : 8U;
                    m_interval = ep_int;
                    cur_kind = 0;
                } else if (cur_kind == 1 && !found_kbd) {
                    found_kbd = 1;
                    k_iface = cur_iface;
                    k_ep_addr = ep_addr;
                    k_mps = ep_mps > 0 ? ep_mps : 8U;
                    k_interval = ep_int;
                    cur_kind = 0;
                }
            }
        }
        pos = (uint16_t)(pos + dlen);
    }

    if (!found_mouse && !found_kbd) {
        return;
    }

    /* SET_CONFIGURATION */
    (void)ep0_control_xfer(slot_id, &ep0_ring, 0x00U, 9U, cfg_val, 0U, 0U, NULL);

    /* Configure Interrupt IN endpoint(s) */
    uefi_memzero(in_ctx, 33U * g_ctx_sz);
    uint32_t max_dci = 1U;
    uint32_t add_flags = (1U << 0); /* A0 = Slot Context */

    if (found_mouse) {
        uint8_t dci = (uint8_t)(((m_ep_addr & 0x0FU) * 2U) + 1U);
        if (dci > max_dci) max_dci = dci;
        add_flags |= (1U << dci);

        ring_init(&g_mouse_ep.ring, XFER_RING_TRBS);
        g_mouse_ep.buf = (uint8_t *)uefi_dma_alloc(64, 64);
        g_mouse_ep.slot_id = slot_id;
        g_mouse_ep.dci = dci;
        g_mouse_ep.mps = m_mps;
        g_mouse_ep.active = 1;

        uint32_t *ep_ctx = (uint32_t *)(in_ctx + ((size_t)dci + 1U) * g_ctx_sz);
        uint32_t iv = calc_xhci_interval(speed, m_interval);
        ep_ctx[0] = (iv << 16);
        ep_ctx[1] = ((uint32_t)m_mps << 16) | (7U << 3) | (3U << 1); /* Interrupt IN (7), CErr=3 */
        uint64_t rdeq = (uint64_t)(uintptr_t)g_mouse_ep.ring.trbs | 1ULL;
        ep_ctx[2] = (uint32_t)(rdeq & 0xFFFFFFFFU);
        ep_ctx[3] = (uint32_t)(rdeq >> 32);
        ep_ctx[4] = ((uint32_t)m_mps << 16) | 8U; /* MaxESITPayloadLo | AvgTRBLen */
    }

    if (found_kbd) {
        uint8_t dci = (uint8_t)(((k_ep_addr & 0x0FU) * 2U) + 1U);
        if (dci > max_dci) max_dci = dci;
        add_flags |= (1U << dci);

        ring_init(&g_kbd_ep.ring, XFER_RING_TRBS);
        g_kbd_ep.buf = (uint8_t *)uefi_dma_alloc(64, 64);
        g_kbd_ep.slot_id = slot_id;
        g_kbd_ep.dci = dci;
        g_kbd_ep.mps = k_mps;
        g_kbd_ep.active = 1;

        uint32_t *ep_ctx = (uint32_t *)(in_ctx + ((size_t)dci + 1U) * g_ctx_sz);
        uint32_t iv = calc_xhci_interval(speed, k_interval);
        ep_ctx[0] = (iv << 16);
        ep_ctx[1] = ((uint32_t)k_mps << 16) | (7U << 3) | (3U << 1); /* Interrupt IN (7), CErr=3 */
        uint64_t rdeq = (uint64_t)(uintptr_t)g_kbd_ep.ring.trbs | 1ULL;
        ep_ctx[2] = (uint32_t)(rdeq & 0xFFFFFFFFU);
        ep_ctx[3] = (uint32_t)(rdeq >> 32);
        ep_ctx[4] = ((uint32_t)k_mps << 16) | 8U;
    }

    /* Copy existing Slot Context from Output Device Context and update ContextEntries */
    uefi_memcpy(slot_ctx, dev_ctx, g_ctx_sz);
    slot_ctx[0] = (slot_ctx[0] & ~(0x1FU << 27)) | ((max_dci & 0x1FU) << 27);
    icc[1] = add_flags;

    if (send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                 (TRB_CONFIG_EP << 10) | ((uint32_t)slot_id << 24), &cc, NULL) != 0 ||
        cc != 1U) {
        if (found_mouse) g_mouse_ep.active = 0;
        if (found_kbd) g_kbd_ep.active = 0;
        return;
    }

    /* SET_PROTOCOL(0 = Boot Protocol) and SET_IDLE(0) on each bound HID interface */
    if (found_mouse) {
        (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0BU, 0U, m_iface, 0U, NULL);
        (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0AU, 0U, m_iface, 0U, NULL);
        g_info.mouse_bound = 1;
        g_info.mouse_slot = slot_id;
        g_info.mouse_dci = g_mouse_ep.dci;
        g_info.mouse_vid = vid;
        g_info.mouse_pid = pid;
        g_info.mouse_mps = m_mps;
        queue_hid_trb(&g_mouse_ep);
    }
    if (found_kbd) {
        (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0BU, 0U, k_iface, 0U, NULL);
        (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0AU, 0U, k_iface, 0U, NULL);
        g_info.kbd_bound = 1;
        g_info.kbd_slot = slot_id;
        g_info.kbd_dci = g_kbd_ep.dci;
        g_info.kbd_vid = vid;
        g_info.kbd_pid = pid;
        g_info.kbd_mps = k_mps;
        queue_hid_trb(&g_kbd_ep);
    }
}

int xhci_init(XhciInfo *info_out) {
    uefi_memzero(&g_info, sizeof(g_info));
    uefi_memzero(&g_mouse_ep, sizeof(g_mouse_ep));
    uefi_memzero(&g_kbd_ep, sizeof(g_kbd_ep));

    /* 1. Scan PCI buses for xHCI Host Controller (class=0x0C, subclass=0x03, prog_if=0x30) */
    for (uint32_t bus = 0; bus < 256U && !g_info.found; bus++) {
        for (uint32_t dev = 0; dev < 32U && !g_info.found; dev++) {
            uint32_t id0 = pci_r32((uint8_t)bus, (uint8_t)dev, 0, 0x00);
            if ((id0 & 0xFFFFU) == 0xFFFFU) continue;
            uint32_t hdr = pci_r32((uint8_t)bus, (uint8_t)dev, 0, 0x0C);
            uint32_t max_func = ((hdr >> 16) & 0x80U) ? 8U : 1U;
            for (uint32_t func = 0; func < max_func; func++) {
                uint32_t id = pci_r32((uint8_t)bus, (uint8_t)dev, (uint8_t)func, 0x00);
                if ((id & 0xFFFFU) == 0xFFFFU) continue;
                uint32_t cls = pci_r32((uint8_t)bus, (uint8_t)dev, (uint8_t)func, 0x08);
                uint8_t base_cls = (uint8_t)(cls >> 24);
                uint8_t sub_cls = (uint8_t)((cls >> 16) & 0xFFU);
                uint8_t prog_if = (uint8_t)((cls >> 8) & 0xFFU);
                if (base_cls == 0x0CU && sub_cls == 0x03U && prog_if == 0x30U) {
                    g_info.found = 1;
                    g_info.pci_bus = (uint8_t)bus;
                    g_info.pci_dev = (uint8_t)dev;
                    g_info.pci_func = (uint8_t)func;
                    g_info.vendor_id = (uint16_t)(id & 0xFFFFU);
                    g_info.device_id = (uint16_t)(id >> 16);
                    break;
                }
            }
        }
    }
    if (!g_info.found) {
        if (info_out) *info_out = g_info;
        return -1;
    }

    /* Enable Memory Space (bit 1) + Bus Master (bit 2) */
    uint32_t cmd = pci_r32(g_info.pci_bus, g_info.pci_dev, g_info.pci_func, 0x04);
    cmd |= 0x06U;
    pci_w32(g_info.pci_bus, g_info.pci_dev, g_info.pci_func, 0x04, cmd);

    uint32_t bar0_lo = pci_r32(g_info.pci_bus, g_info.pci_dev, g_info.pci_func, 0x10);
    uint64_t bar0 = (uint64_t)(bar0_lo & ~0x0FU);
    if (((bar0_lo >> 1) & 3U) == 2U) {
        uint32_t bar0_hi = pci_r32(g_info.pci_bus, g_info.pci_dev, g_info.pci_func, 0x14);
        bar0 |= ((uint64_t)bar0_hi << 32);
    }
    if (bar0 == 0) {
        if (info_out) *info_out = g_info;
        return -2;
    }
    g_info.bar0 = bar0;

    g_cap_base = (uintptr_t)bar0;
    uint8_t cap_len = (uint8_t)(uefi_mmio_r32(g_cap_base) & 0xFFU);
    uint32_t hcsp1 = uefi_mmio_r32(g_cap_base + 0x04U);
    uint32_t hcsp2 = uefi_mmio_r32(g_cap_base + 0x08U);
    uint32_t hccp1 = uefi_mmio_r32(g_cap_base + 0x10U);
    uint32_t dboff = uefi_mmio_r32(g_cap_base + 0x14U) & ~0x3U;
    uint32_t rtsoff = uefi_mmio_r32(g_cap_base + 0x18U) & ~0x1FU;

    g_op_base = g_cap_base + cap_len;
    g_db_base = g_cap_base + dboff;
    g_rt_base = g_cap_base + rtsoff;
    g_ctx_sz = (hccp1 & (1U << 2)) ? 64U : 32U;
    g_info.context_size = g_ctx_sz;
    g_info.max_slots = hcsp1 & 0xFFU;
    g_info.max_ports = (hcsp1 >> 24) & 0xFFU;
    if (g_info.max_slots > 32U) g_info.max_slots = 32U;

    /* 2. xHCI BIOS/OS Handoff (Extended Capability ID=1 USBLEGSUP) */
    uint32_t xecp = (hccp1 >> 16) << 2;
    g_info.bios_handoff_ok = 1;
    for (uint32_t hops = 0; hops < 64U && xecp != 0; hops++) {
        uint32_t reg = uefi_mmio_r32(g_cap_base + xecp);
        uint8_t cap_id = (uint8_t)(reg & 0xFFU);
        if (cap_id == 1U) {
            uefi_mmio_w32(g_cap_base + xecp, reg | (1U << 24));
            g_info.bios_handoff_ok = 0;
            for (uint32_t t = 0; t < 250U; t++) {
                if ((uefi_mmio_r32(g_cap_base + xecp) & (1U << 16)) == 0) {
                    g_info.bios_handoff_ok = 1;
                    break;
                }
                uefi_delay_us(1000);
            }
            /* Disable legacy SMIs */
            uint32_t legctl = uefi_mmio_r32(g_cap_base + xecp + 4U);
            uefi_mmio_w32(g_cap_base + xecp + 4U, (legctl & 0x000E0000U) | 0xE0000000U);
            break;
        }
        uint32_t next = ((reg >> 8) & 0xFFU) << 2;
        if (next == 0) break;
        xecp += next;
    }

    /* 3. Halt and Reset xHCI Controller */
    uint32_t usbcmd = uefi_mmio_r32(g_op_base + 0x00U);
    uefi_mmio_w32(g_op_base + 0x00U, usbcmd & ~1U);
    for (uint32_t t = 0; t < 200U; t++) {
        if ((uefi_mmio_r32(g_op_base + 0x04U) & 1U) != 0) break;
        uefi_delay_us(1000);
    }
    uefi_mmio_w32(g_op_base + 0x00U, (1U << 1)); /* HCRST */
    for (uint32_t t = 0; t < 500U; t++) {
        uint32_t c = uefi_mmio_r32(g_op_base + 0x00U);
        uint32_t s = uefi_mmio_r32(g_op_base + 0x04U);
        if ((c & (1U << 1)) == 0 && (s & (1U << 11)) == 0) break;
        uefi_delay_us(1000);
    }

    /* 4. Configure MaxSlotsEn, DCBAA, and Scratchpad Buffers (critical for Intel xHCI) */
    uefi_mmio_w32(g_op_base + 0x38U, g_info.max_slots);
    g_dcbaa = (uint64_t *)uefi_dma_alloc(256U * sizeof(uint64_t), 64);

    uint32_t max_sp = (((hcsp2 >> 21) & 0x1FU) << 5) | ((hcsp2 >> 27) & 0x1FU);
    if (max_sp > 0) {
        if (max_sp > 64U) max_sp = 64U;
        uint64_t *sp_arr = (uint64_t *)uefi_dma_alloc((size_t)max_sp * sizeof(uint64_t), 64);
        for (uint32_t i = 0; i < max_sp; i++) {
            void *page = uefi_dma_alloc(4096, 4096);
            sp_arr[i] = (uint64_t)(uintptr_t)page;
        }
        g_dcbaa[0] = (uint64_t)(uintptr_t)sp_arr;
    }
    uefi_mmio_w64(g_op_base + 0x30U, (uint64_t)(uintptr_t)g_dcbaa);

    /* 5. Set up Command Ring & Event Ring (Interrupter 0) */
    ring_init(&g_cmd_ring, CMD_RING_TRBS);
    uefi_mmio_w64(g_op_base + 0x18U, (uint64_t)(uintptr_t)g_cmd_ring.trbs | 1ULL);

    g_evt_ring = (XhciTrb *)uefi_dma_alloc(EVT_RING_TRBS * sizeof(XhciTrb), 64);
    g_evt_deq = 0;
    g_evt_ccs = 1;
    XhciErstEntry *erst = (XhciErstEntry *)uefi_dma_alloc(sizeof(XhciErstEntry), 64);
    erst[0].ring_base = (uint64_t)(uintptr_t)g_evt_ring;
    erst[0].ring_size = EVT_RING_TRBS;
    erst[0].rsvd = 0;

    uefi_mmio_w32(g_rt_base + 0x20U + 0x08U, 1U); /* ERSTSZ = 1 */
    uefi_mmio_w64(g_rt_base + 0x20U + 0x18U, (uint64_t)(uintptr_t)g_evt_ring); /* ERDP */
    uefi_mmio_w64(g_rt_base + 0x20U + 0x10U, (uint64_t)(uintptr_t)erst);       /* ERSTBA */
    uefi_mmio_w32(g_rt_base + 0x20U + 0x00U, 0x02U); /* IMAN: IE=1 */

    /* 6. Start xHCI Controller (RS=1, INTE=1) */
    uefi_mmio_w32(g_op_base + 0x00U, 0x05U);
    for (uint32_t t = 0; t < 200U; t++) {
        if ((uefi_mmio_r32(g_op_base + 0x04U) & 1U) == 0) break;
        uefi_delay_us(1000);
    }
    g_info.initialized = 1;

    /* Brief settle delay for root hub ports */
    uefi_delay_us(50000);

    /* 7. Scan Root Hub Ports & Enumerate Connected HID Devices */
    for (uint32_t p = 1U; p <= g_info.max_ports; p++) {
        uintptr_t portsc_addr = g_op_base + 0x400U + (uintptr_t)(p - 1U) * 0x10U;
        uint32_t sc = uefi_mmio_r32(portsc_addr);
        if ((sc & 1U) == 0) continue; /* CCS == 0 */

        g_info.active_ports++;
        uint32_t speed = (sc >> 10) & 0xFU;
        /* Reset USB2 ports or any port not yet enabled (PED == 0) */
        if ((sc & (1U << 1)) == 0) {
            /* Preserve PP (bit 9), clear RW1C bits by writing 0, set PR (bit 4) */
            uefi_mmio_w32(portsc_addr, (sc & (1U << 9)) | (1U << 4));
            for (uint32_t t = 0; t < 200U; t++) {
                sc = uefi_mmio_r32(portsc_addr);
                if ((sc & (1U << 21)) != 0 || (sc & (1U << 1)) != 0) break;
                uefi_delay_us(1000);
            }
            /* Clear PRC (bit 21) and CSC (bit 17) */
            sc = uefi_mmio_r32(portsc_addr);
            uefi_mmio_w32(portsc_addr, (sc & (1U << 9)) | (1U << 21) | (1U << 17));
            uefi_delay_us(10000);
            sc = uefi_mmio_r32(portsc_addr);
            speed = (sc >> 10) & 0xFU;
        }
        if ((sc & (1U << 1)) != 0 && speed > 0) {
            enumerate_port(p, speed);
        }
    }

    if (info_out) *info_out = g_info;
    return 0;
}

void xhci_poll_hid(xhci_hid_report_cb mouse_cb, xhci_hid_report_cb kbd_cb) {
    if (!g_info.initialized) return;

    /* Process up to 32 pending Event Ring entries non-blockingly */
    for (uint32_t budget = 0; budget < 32U; budget++) {
        XhciTrb *e = &g_evt_ring[g_evt_deq];
        uint32_t ctrl = e->control;
        if ((ctrl & 1U) != g_evt_ccs) break;

        uint32_t type = (ctrl >> 10) & 0x3FU;
        uint32_t cc = (e->status >> 24) & 0xFFU;
        uint32_t rem = e->status & 0xFFFFFFU;
        uint8_t slot = (uint8_t)((ctrl >> 24) & 0xFFU);
        uint8_t dci = (uint8_t)((ctrl >> 16) & 0x1FU);

        g_info.events_processed++;
        evt_advance();

        if (type == TRB_TRANSFER_EVT && (cc == 1U || cc == 13U)) {
            if (g_mouse_ep.active && slot == g_mouse_ep.slot_id && dci == g_mouse_ep.dci) {
                uint32_t xfer_len = (g_mouse_ep.mps > rem) ? (g_mouse_ep.mps - rem) : 0U;
                if (mouse_cb && xfer_len >= 3U) {
                    mouse_cb(g_mouse_ep.buf, xfer_len);
                }
                queue_hid_trb(&g_mouse_ep);
            } else if (g_kbd_ep.active && slot == g_kbd_ep.slot_id && dci == g_kbd_ep.dci) {
                uint32_t xfer_len = (g_kbd_ep.mps > rem) ? (g_kbd_ep.mps - rem) : 0U;
                if (kbd_cb && xfer_len >= 8U) {
                    kbd_cb(g_kbd_ep.buf, xfer_len);
                }
                queue_hid_trb(&g_kbd_ep);
            }
        }
    }
}

const XhciInfo *xhci_get_info(void) {
    return &g_info;
}
