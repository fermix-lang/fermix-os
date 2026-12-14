/* Fermix OS UEFI x86_64 — Real-Hardware & QEMU xHCI USB 3.x + USB Hub + Composite HID Driver.
 * Zero libc, 100% RAM-only DMA pool (< 4 GiB), bounded timeouts everywhere.
 *
 * Key real-hardware fixes (Intel Core Ultra xHCI @ 00:14.0 & 2.4G wireless mouse dongles):
 *  1. Preserve existing Slot + EP0 Device Context when issuing EVALUATE_CONTEXT for FS MPS.
 *  2. Wait for PORTSC.PR == 0 before clearing RW1C bits and wait TRSTRCY (20ms).
 *  3. Support multi-controller PCI scan (e.g. TCSS 00:0D.0 + PCH 00:14.0).
 *  4. Support 1-level onboard/external USB 2.0/3.0 Hubs (class 0x09) with HS->FS/LS TT routing.
 *  5. Parse full composite Config Descriptors (up to 2048B) + HID Report Descriptors (0x22)
 *     to bind both Boot-Protocol and Report-Protocol (with Report ID / 12-bit / 16-bit XY)
 *     2.4G wireless mouse dongles across up to 4 concurrent mouse Interrupt IN endpoints.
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
#define TRB_DISABLE_SLOT  10U
#define TRB_ADDR_DEVICE   11U
#define TRB_CONFIG_EP     12U
#define TRB_EVAL_CTX      13U
#define TRB_RESET_EP      14U
#define TRB_SET_TR_DEQ    16U
#define TRB_TRANSFER_EVT  32U
#define TRB_CMD_COMPLETE  33U

#define CMD_RING_TRBS 256U
#define EVT_RING_TRBS 256U
#define XFER_RING_TRBS 64U

#define XHCI_MAX_MOUSE_EPS 4U
#define XHCI_MAX_KBD_EPS   2U
#define XHCI_MAX_CONTROLLERS 4U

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
    int is_mouse;
    int is_kbd;
    int has_report_id;
    uint8_t mouse_report_id;
    uint8_t xy_bits;       /* 8, 12, or 16 */
    uint8_t btn_byte_off;  /* offset after optional report_id */
    uint8_t xy_byte_off;   /* offset after optional report_id */
    uint8_t wheel_byte_off;
    int has_wheel;
} HidReportMeta;

typedef struct {
    int active;
    uint8_t slot_id;
    uint8_t dci;
    uint16_t mps;
    uint8_t use_report_proto;
    HidReportMeta meta;
    XhciRing ring;
    uint8_t *buf;
} XhciHidEndpoint;

typedef struct {
    uint8_t bus;
    uint8_t dev;
    uint8_t func;
    uint16_t vid;
    uint16_t pid;
    uint64_t bar0;
} XhciPciLoc;

static XhciInfo g_info;
static xhci_progress_cb g_progress_cb = NULL;

void xhci_set_progress_cb(xhci_progress_cb cb) {
    g_progress_cb = cb;
}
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

static XhciHidEndpoint g_mouse_eps[XHCI_MAX_MOUSE_EPS];
static XhciHidEndpoint g_kbd_eps[XHCI_MAX_KBD_EPS];
static uint32_t g_mouse_ep_count = 0;
static uint32_t g_kbd_ep_count = 0;

/* Shared scratch DMA buffers (reused across port enumerations to keep DMA pool tiny) */
static uint8_t *g_cfg_buf = NULL;
static uint8_t *g_rep_buf = NULL;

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

static int wait_event(uint32_t wanted_type, uint64_t wanted_trb_ptr, uint8_t match_slot,
                      uint8_t match_dci, uint32_t *out_cc, uint8_t *out_slot, uint32_t *out_rem,
                      uint32_t timeout_us) {
    for (uint32_t elapsed = 0; elapsed < timeout_us; elapsed += 100U) {
        XhciTrb *e = &g_evt_ring[g_evt_deq];
        uint32_t ctrl = e->control;
        if ((ctrl & 1U) == g_evt_ccs) {
            uint32_t type = (ctrl >> 10) & 0x3FU;
            uint32_t cc = (e->status >> 24) & 0xFFU;
            uint32_t rem = e->status & 0xFFFFFFU;
            uint8_t slot = (uint8_t)((ctrl >> 24) & 0xFFU);
            uint8_t dci = (uint8_t)((ctrl >> 16) & 0x1FU);
            uint64_t ptr = e->param;
            g_info.events_processed++;
            evt_advance();

            if (type == wanted_type && (wanted_trb_ptr == 0 || ptr == wanted_trb_ptr)) {
                if (out_cc) *out_cc = cc;
                if (out_slot) *out_slot = slot;
                if (out_rem) *out_rem = rem;
                return 0;
            }
            /* Abort early on non-success Transfer Event for the same EP (e.g. STALL=6). */
            if (wanted_type == TRB_TRANSFER_EVT && type == TRB_TRANSFER_EVT &&
                match_slot != 0 && slot == match_slot && dci == match_dci &&
                cc != 1U && cc != 13U) {
                if (out_cc) *out_cc = cc;
                if (out_slot) *out_slot = slot;
                if (out_rem) *out_rem = rem;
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
    return wait_event(TRB_CMD_COMPLETE, trb_ptr, 0, 0, out_cc, out_slot, NULL, 250000U);
}

static void reset_ep0_if_stalled(uint8_t slot_id, XhciRing *ep0) {
    uint32_t cc = 0;
    (void)send_cmd(0, 0, (TRB_RESET_EP << 10) | (1U << 16) | ((uint32_t)slot_id << 24), &cc, NULL);
    uint64_t next_deq = (uint64_t)(uintptr_t)&ep0->trbs[ep0->enq] | (uint64_t)(ep0->pcs & 1U);
    (void)send_cmd(next_deq, 0, (TRB_SET_TR_DEQ << 10) | (1U << 16) | ((uint32_t)slot_id << 24),
                   &cc, NULL);
}

static int ep0_control_xfer_len(uint8_t slot_id, XhciRing *ep0, uint8_t bmReqType, uint8_t bRequest,
                                uint16_t wValue, uint16_t wIndex, uint16_t wLength, void *data_buf,
                                uint32_t *actual_len_out) {
    uint64_t setup = (uint64_t)bmReqType | ((uint64_t)bRequest << 8) | ((uint64_t)wValue << 16) |
                     ((uint64_t)wIndex << 32) | ((uint64_t)wLength << 48);
    uint32_t trt = 0U;
    if (wLength > 0) {
        trt = (bmReqType & 0x80U) ? 3U : 2U;
    }
    ring_push(ep0, setup, 8U, (TRB_SETUP_STAGE << 10) | (1U << 6) | (trt << 16));

    uint64_t data_ptr = 0;
    if (wLength > 0 && data_buf != NULL) {
        uint32_t dir_in = (bmReqType & 0x80U) ? (1U << 16) : 0U;
        data_ptr = ring_push(ep0, (uint64_t)(uintptr_t)data_buf, (uint32_t)wLength,
                             (TRB_DATA_STAGE << 10) | dir_in | (1U << 2)); /* ISP=1 */
    }

    uint32_t status_dir = (wLength > 0 && (bmReqType & 0x80U)) ? 0U : (1U << 16);
    uint64_t status_ptr = ring_push(ep0, 0, 0, (TRB_STATUS_STAGE << 10) | status_dir | (1U << 5));

    ring_doorbell(slot_id, 1U); /* DCI 1 = EP0 */

    uint32_t cc = 0;
    uint32_t rem = 0;
    uint32_t actual = wLength;

    /* Drain any Short-Packet Data Stage event before Status Stage completes. */
    for (int step = 0; step < 3; step++) {
        uint64_t wait_ptr = status_ptr;
        if (wait_event(TRB_TRANSFER_EVT, wait_ptr, slot_id, 1U, &cc, NULL, &rem, 250000U) != 0) {
            return -1;
        }
        if (cc == 1U || cc == 13U) {
            if (data_ptr != 0 && rem <= wLength && cc == 13U) {
                actual = wLength - rem;
            }
            if (actual_len_out) *actual_len_out = actual;
            return 0;
        }
        if (cc == 6U) {
            /* STALL on EP0: cleanly reset endpoint so subsequent transfers succeed */
            reset_ep0_if_stalled(slot_id, ep0);
        }
        return -(int)cc;
    }
    return -1;
}

static int ep0_control_xfer(uint8_t slot_id, XhciRing *ep0, uint8_t bmReqType, uint8_t bRequest,
                            uint16_t wValue, uint16_t wIndex, uint16_t wLength, void *data_buf) {
    return ep0_control_xfer_len(slot_id, ep0, bmReqType, bRequest, wValue, wIndex, wLength,
                                data_buf, NULL);
}

static uint32_t calc_xhci_interval(uint32_t speed, uint8_t bInterval) {
    if (speed == 3U || speed >= 4U) {
        uint32_t v = (bInterval > 0) ? (uint32_t)(bInterval - 1U) : 3U;
        if (v > 15U) v = 15U;
        return v;
    }
    /* LS/FS: bInterval in 1ms frames -> 125us exponent (3..10). */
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
    ring_push(&ep->ring, (uint64_t)(uintptr_t)ep->buf, len,
              (TRB_NORMAL << 10) | (1U << 5) | (1U << 2));
    ring_doorbell(ep->slot_id, ep->dci);
}

/* Lightweight zero-alloc HID Report Descriptor parser to classify Mouse/Kbd interfaces
 * and extract Report ID + X/Y bit-width for modern 2.4G wireless mouse receivers.
 */
static void parse_hid_report_desc(const uint8_t *desc, uint32_t len, HidReportMeta *out) {
    uefi_memzero(out, sizeof(*out));
    out->xy_bits = 8;
    out->btn_byte_off = 0;
    out->xy_byte_off = 1;
    out->wheel_byte_off = 3;

    uint32_t usage_page = 0;
    uint32_t report_size = 0;
    uint32_t report_count = 0;
    uint8_t cur_report_id = 0;
    int in_mouse_app = 0;
    int col_depth = 0;
    int mouse_col_depth = 0;
    uint32_t bit_off = 0;
    int seen_x = 0;
    int seen_btn = 0;
    int seen_wheel = 0;
    uint32_t usages[16];
    uint32_t usage_cnt = 0;

    uint32_t pos = 0;
    while (pos < len) {
        uint8_t prefix = desc[pos++];
        if (prefix == 0xFEU) {
            if (pos + 2U > len) break;
            uint8_t dsz = desc[pos];
            pos += 2U + dsz;
            continue;
        }
        uint8_t bsize = prefix & 3U;
        if (bsize == 3U) bsize = 4U;
        uint8_t btype = (prefix >> 2) & 3U;
        uint8_t btag = (prefix >> 4) & 0xFU;
        if (pos + bsize > len) break;

        uint32_t val = 0;
        for (uint8_t i = 0; i < bsize; i++) {
            val |= ((uint32_t)desc[pos + i]) << (i * 8U);
        }
        pos += bsize;

        if (btype == 1U) {
            /* Global item */
            if (btag == 0U) usage_page = val;
            else if (btag == 7U) report_size = val;
            else if (btag == 9U) report_count = val;
            else if (btag == 8U) {
                cur_report_id = (uint8_t)val;
                bit_off = 0;
            }
        } else if (btype == 2U) {
            /* Local item */
            if (btag == 0U && usage_cnt < 16U) {
                usages[usage_cnt++] = val;
            }
        } else if (btype == 0U) {
            /* Main item */
            if (btag == 10U) {
                /* Collection */
                col_depth++;
                if (val == 1U && usage_page == 0x01U && usage_cnt > 0) {
                    if (usages[0] == 0x02U) {
                        out->is_mouse = 1;
                        in_mouse_app = 1;
                        mouse_col_depth = col_depth;
                        bit_off = 0;
                    } else if (usages[0] == 0x06U) {
                        out->is_kbd = 1;
                    }
                }
            } else if (btag == 12U) {
                /* End Collection */
                if (in_mouse_app && col_depth == mouse_col_depth) {
                    in_mouse_app = 0;
                }
                if (col_depth > 0) col_depth--;
            } else if (btag == 8U && in_mouse_app) {
                /* Input item inside Mouse Application Collection */
                uint32_t total_bits = report_size * report_count;
                if ((val & 1U) == 0) {
                    /* Data (not Constant padding) */
                    if (cur_report_id != 0 && !out->has_report_id) {
                        out->has_report_id = 1;
                        out->mouse_report_id = cur_report_id;
                    }
                    if (usage_page == 0x09U && !seen_btn) {
                        seen_btn = 1;
                        out->btn_byte_off = (uint8_t)(bit_off / 8U);
                    } else if (usage_page == 0x01U) {
                        for (uint32_t u = 0; u < usage_cnt; u++) {
                            if (usages[u] == 0x30U && !seen_x) {
                                seen_x = 1;
                                out->xy_byte_off = (uint8_t)(bit_off / 8U);
                                if (report_size == 12U || report_size == 16U) {
                                    out->xy_bits = (uint8_t)report_size;
                                } else {
                                    out->xy_bits = 8U;
                                }
                            } else if (usages[u] == 0x38U && !seen_wheel) {
                                seen_wheel = 1;
                                out->has_wheel = 1;
                                out->wheel_byte_off = (uint8_t)(bit_off / 8U);
                            }
                        }
                    }
                }
                bit_off += total_bits;
            }
            usage_cnt = 0;
        }
    }
}

static int8_t clamp_i32_to_i8(int32_t v) {
    if (v > 127) return 127;
    if (v < -127) return -127;
    return (int8_t)v;
}

/* Normalize Report-Protocol mouse packet (including Report ID & 12/16-bit X/Y)
 * into a 4-byte standard Boot-Mouse payload for pure-Fermix `fermix_hid_decode_mouse`.
 */
static int normalize_mouse_report(const XhciHidEndpoint *ep, const uint8_t *raw, uint32_t len,
                                  uint8_t out4[4]) {
    if (len < 3U) return 0;
    if (!ep->use_report_proto) {
        out4[0] = raw[0];
        out4[1] = raw[1];
        out4[2] = raw[2];
        out4[3] = (len >= 4U) ? raw[3] : 0U;
        return 1;
    }

    const uint8_t *p = raw;
    uint32_t plen = len;
    if (ep->meta.has_report_id) {
        if (raw[0] != ep->meta.mouse_report_id) return 0;
        p = raw + 1U;
        plen = len - 1U;
    }
    if (plen < 3U) return 0;

    uint8_t btn_off = ep->meta.btn_byte_off;
    uint8_t xy_off = ep->meta.xy_byte_off;
    if (btn_off >= plen) btn_off = 0U;
    out4[0] = p[btn_off];

    int32_t dx = 0;
    int32_t dy = 0;
    if (ep->meta.xy_bits == 16U && (uint32_t)xy_off + 4U <= plen) {
        int16_t sx = (int16_t)((uint16_t)p[xy_off] | ((uint16_t)p[xy_off + 1U] << 8));
        int16_t sy = (int16_t)((uint16_t)p[xy_off + 2U] | ((uint16_t)p[xy_off + 3U] << 8));
        dx = sx;
        dy = sy;
    } else if (ep->meta.xy_bits == 12U && (uint32_t)xy_off + 3U <= plen) {
        uint32_t b0 = p[xy_off];
        uint32_t b1 = p[xy_off + 1U];
        uint32_t b2 = p[xy_off + 2U];
        int32_t sx = (int32_t)(b0 | ((b1 & 0x0FU) << 8));
        int32_t sy = (int32_t)((b1 >> 4) | (b2 << 4));
        if (sx & 0x800) sx |= ~0xFFF;
        if (sy & 0x800) sy |= ~0xFFF;
        dx = sx;
        dy = sy;
    } else if ((uint32_t)xy_off + 2U <= plen) {
        dx = (int8_t)p[xy_off];
        dy = (int8_t)p[xy_off + 1U];
    } else {
        dx = (int8_t)p[1];
        dy = (int8_t)p[2];
    }

    out4[1] = (uint8_t)clamp_i32_to_i8(dx);
    out4[2] = (uint8_t)clamp_i32_to_i8(dy);
    if (ep->meta.has_wheel && ep->meta.wheel_byte_off < plen) {
        out4[3] = p[ep->meta.wheel_byte_off];
    } else {
        out4[3] = 0U;
    }
    return 1;
}

typedef struct {
    int kind; /* 1=kbd, 2=mouse, 3=hid_unknown */
    uint8_t if_num;
    uint8_t if_subcls;
    uint8_t if_proto;
    uint8_t ep_addr;
    uint8_t ep_interval;
    uint16_t ep_mps;
    uint16_t hid_rep_len;
    HidReportMeta meta;
} CandHidIf;

static void enumerate_device(uint32_t root_port, uint32_t route_str, uint32_t speed,
                             uint8_t parent_hub_slot, uint8_t parent_port, int depth);

static void enumerate_usb_hub(uint8_t hub_slot, XhciRing *ep0_ring, uint8_t *dev_ctx,
                              uint8_t *in_ctx, uint32_t root_port, uint32_t hub_speed,
                              uint8_t cfg_val) {
    /* SET_CONFIGURATION on the Hub first */
    if (ep0_control_xfer(hub_slot, ep0_ring, 0x00U, 9U, cfg_val, 0U, 0U, NULL) != 0) {
        return;
    }

    /* Read Hub Descriptor (0x29 for USB2, 0x2A for USB3) */
    uint16_t hub_desc_val = (hub_speed >= 4U) ? 0x2A00U : 0x2900U;
    uint8_t *hbuf = (uint8_t *)uefi_dma_alloc(64, 64);
    if (ep0_control_xfer(hub_slot, ep0_ring, 0xA0U, 6U, hub_desc_val, 0U, 12U, hbuf) != 0) {
        return;
    }
    uint8_t num_ports = hbuf[2];
    uint16_t hub_chars = (uint16_t)hbuf[3] | ((uint16_t)hbuf[4] << 8);
    if (num_ports == 0 || num_ports > 15U) return;

    g_info.hubs_found++;

    /* Update Hub Slot Context with Hub=1 (bit 26), Number of Ports, and TTT */
    uefi_memzero(in_ctx, 33U * g_ctx_sz);
    uint32_t *icc = (uint32_t *)in_ctx;
    uint32_t *slot_ctx = (uint32_t *)(in_ctx + g_ctx_sz);
    uefi_memcpy(slot_ctx, dev_ctx, g_ctx_sz);
    slot_ctx[0] |= (1U << 26); /* Hub = 1 */
    slot_ctx[1] = (slot_ctx[1] & ~(0xFFU << 24)) | ((uint32_t)num_ports << 24);
    if (hub_speed == 3U) {
        uint32_t ttt = (hub_chars >> 5) & 3U;
        slot_ctx[2] = (slot_ctx[2] & ~(3U << 16)) | (ttt << 16);
    }
    if (((slot_ctx[0] >> 27) & 0x1FU) < 1U) {
        slot_ctx[0] = (slot_ctx[0] & ~(0x1FU << 27)) | (1U << 27);
    }
    icc[0] = 0U;        /* Drop flags = 0 */
    icc[1] = (1U << 0); /* A0 = Slot Context */
    uint32_t cc = 0;
    (void)send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                   (TRB_CONFIG_EP << 10) | ((uint32_t)hub_slot << 24), &cc, NULL);
    g_info.hub_cfg_cc = cc;

    /* Power on all Hub downstream ports */
    for (uint8_t p = 1U; p <= num_ports; p++) {
        (void)ep0_control_xfer(hub_slot, ep0_ring, 0x23U, 3U, 8U, p, 0U, NULL); /* PORT_POWER */
    }
    uefi_delay_us(25000);

    /* Probe & reset each connected Hub downstream port */
    for (uint8_t p = 1U; p <= num_ports; p++) {
        uefi_memzero(hbuf, 8);
        if (ep0_control_xfer(hub_slot, ep0_ring, 0xA3U, 0U, 0U, p, 4U, hbuf) != 0) {
            continue;
        }
        uint16_t pst = (uint16_t)hbuf[0] | ((uint16_t)hbuf[1] << 8);
        if ((pst & 1U) == 0) continue; /* PORT_CONNECTION == 0 */

        /* Issue PORT_RESET (feature 4) */
        if (ep0_control_xfer(hub_slot, ep0_ring, 0x23U, 3U, 4U, p, 0U, NULL) != 0) {
            continue;
        }
        for (uint32_t t = 0; t < 150U; t++) {
            uefi_delay_us(1000);
            if (ep0_control_xfer(hub_slot, ep0_ring, 0xA3U, 0U, 0U, p, 4U, hbuf) != 0) break;
            pst = (uint16_t)hbuf[0] | ((uint16_t)hbuf[1] << 8);
            if ((pst & (1U << 4)) == 0) break; /* PORT_RESET cleared */
        }
        /* Clear C_PORT_RESET (20) and C_PORT_CONNECTION (16) */
        (void)ep0_control_xfer(hub_slot, ep0_ring, 0x23U, 1U, 20U, p, 0U, NULL);
        (void)ep0_control_xfer(hub_slot, ep0_ring, 0x23U, 1U, 16U, p, 0U, NULL);
        uefi_delay_us(12000);

        if (ep0_control_xfer(hub_slot, ep0_ring, 0xA3U, 0U, 0U, p, 4U, hbuf) != 0) {
            continue;
        }
        pst = (uint16_t)hbuf[0] | ((uint16_t)hbuf[1] << 8);
        if ((pst & 3U) != 3U) continue; /* Need Connected + Enabled */

        uint32_t child_speed = 1U; /* Full Speed */
        if (hub_speed >= 4U) {
            child_speed = 4U; /* SuperSpeed */
        } else if ((pst & (1U << 9)) != 0) {
            child_speed = 2U; /* Low Speed */
        } else if ((pst & (1U << 10)) != 0) {
            child_speed = 3U; /* High Speed */
        }

        uint8_t tt_hub = (hub_speed == 3U && (child_speed == 1U || child_speed == 2U)) ? hub_slot : 0U;
        uint8_t tt_port = (tt_hub != 0U) ? p : 0U;
        enumerate_device(root_port, (uint32_t)(p & 0x0FU), child_speed, tt_hub, tt_port, 1);
    }
}

static void enumerate_device(uint32_t root_port, uint32_t route_str, uint32_t speed,
                             uint8_t parent_hub_slot, uint8_t parent_port, int depth) {
    uint32_t cc = 0;
    uint8_t slot_id = 0;
    if (send_cmd(0, 0, (TRB_ENABLE_SLOT << 10), &cc, &slot_id) != 0 || cc != 1U || slot_id == 0) {
        return;
    }

    uint8_t *dev_ctx = (uint8_t *)uefi_dma_alloc(32U * g_ctx_sz, 64);
    g_dcbaa[slot_id] = (uint64_t)(uintptr_t)dev_ctx;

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

    slot_ctx[0] = (1U << 27) | ((speed & 0xFU) << 20) | (route_str & 0xFFFFFU);
    slot_ctx[1] = ((root_port & 0xFFU) << 16);
    if (parent_hub_slot != 0U) {
        slot_ctx[2] = (uint32_t)parent_hub_slot | ((uint32_t)parent_port << 8);
    }

    ep0_ctx[1] = (ep0_mps << 16) | (4U << 3) | (3U << 1); /* Control EP, CErr=3 */
    uint64_t deq = (uint64_t)(uintptr_t)ep0_ring.trbs | 1ULL;
    ep0_ctx[2] = (uint32_t)(deq & 0xFFFFFFFFU);
    ep0_ctx[3] = (uint32_t)(deq >> 32);
    ep0_ctx[4] = 8U;

    if (send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                 (TRB_ADDR_DEVICE << 10) | ((uint32_t)slot_id << 24), &cc, NULL) != 0 ||
        cc != 1U) {
        (void)send_cmd(0, 0, (TRB_DISABLE_SLOT << 10) | ((uint32_t)slot_id << 24), &cc, NULL);
        return;
    }

    /* Brief settle after SET_ADDRESS (USB 2.0 spec >= 2ms) */
    uefi_delay_us(2000);

    /* Read Device Descriptor (first 8 bytes to discover true bMaxPacketSize0) */
    uefi_memzero(g_cfg_buf, 64);
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0100U, 0U, 8U, g_cfg_buf) != 0) {
        return;
    }
    uint32_t real_mps = g_cfg_buf[7];
    if (speed == 1U && real_mps >= 8U && real_mps <= 64U && real_mps != ep0_mps) {
        /* CRITICAL FIX: Copy existing Output Slot + EP0 Context so TR Dequeue Ptr is preserved! */
        uefi_memzero(in_ctx, 33U * g_ctx_sz);
        uefi_memcpy(slot_ctx, dev_ctx, g_ctx_sz);
        uefi_memcpy(ep0_ctx, dev_ctx + g_ctx_sz, g_ctx_sz);
        icc[1] = (1U << 1); /* A1 (EP0) */
        ep0_ctx[1] = (ep0_ctx[1] & 0x0000FFFFU) | (real_mps << 16);
        (void)send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                       (TRB_EVAL_CTX << 10) | ((uint32_t)slot_id << 24), &cc, NULL);
    }

    uint16_t vid = 0;
    uint16_t pid = 0;
    uint8_t dev_cls = 0;
    uefi_memzero(g_cfg_buf, 64);
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0100U, 0U, 18U, g_cfg_buf) == 0) {
        dev_cls = g_cfg_buf[4];
        vid = (uint16_t)g_cfg_buf[8] | ((uint16_t)g_cfg_buf[9] << 8);
        pid = (uint16_t)g_cfg_buf[10] | ((uint16_t)g_cfg_buf[11] << 8);
    }
    g_info.devices_enumerated++;

    /* Record device in diagnostic log early */
    uint32_t log_idx = g_info.dev_log_count;
    if (log_idx < XHCI_MAX_DEV_LOG) {
        g_info.dev_log[log_idx].port = (uint8_t)root_port;
        g_info.dev_log[log_idx].hub_port = parent_port;
        g_info.dev_log[log_idx].speed = (uint8_t)speed;
        g_info.dev_log[log_idx].dev_class = dev_cls;
        g_info.dev_log[log_idx].vid = vid;
        g_info.dev_log[log_idx].pid = pid;
        g_info.dev_log[log_idx].kind = 0;
        g_info.dev_log_count++;
    }

    /* Fast-skip dedicated non-HID/non-Hub device classes (e.g. BT 0xE0, Mass Storage 0x08, UVC 0x0E)
     * to avoid slow Config Descriptor fetches and timeouts during real-hardware boot.
     * Keep 0x00 (interface-defined composite), 0x03 (HID), 0x09 (Hub), and 0xEF (Misc/IAD).
     */
    if (dev_cls != 0x00U && dev_cls != 0x03U && dev_cls != 0x09U && dev_cls != 0xEFU) {
        return;
    }

    /* Read Configuration Descriptor header (9 bytes), then full descriptor (up to 2048 bytes) */
    uefi_memzero(g_cfg_buf, 2048);
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0200U, 0U, 9U, g_cfg_buf) != 0) {
        return;
    }
    uint16_t total_len = (uint16_t)g_cfg_buf[2] | ((uint16_t)g_cfg_buf[3] << 8);
    uint8_t cfg_val = g_cfg_buf[5];
    if (total_len < 9U) return;
    if (total_len > 2048U) total_len = 2048U;
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x80U, 6U, 0x0200U, 0U, total_len, g_cfg_buf) != 0) {
        return;
    }

    /* Handle 1-level USB Hub (class 0x09) so mice plugged into onboard hub ports work! */
    if (dev_cls == 0x09U && depth == 0) {
        if (log_idx < XHCI_MAX_DEV_LOG) g_info.dev_log[log_idx].kind = 4U;
        enumerate_usb_hub(slot_id, &ep0_ring, dev_ctx, in_ctx, root_port, speed, cfg_val);
        return;
    }

    /* Walk ALL interfaces in composite USB device and collect candidate HID Interrupt IN EPs */
    CandHidIf cands[8];
    uint32_t cand_cnt = 0;
    int in_hid_if = 0;
    CandHidIf cur;
    uefi_memzero(&cur, sizeof(cur));

    uint16_t pos = 0;
    while (pos + 2U <= total_len) {
        uint8_t dlen = g_cfg_buf[pos];
        uint8_t dtype = g_cfg_buf[pos + 1U];
        if (dlen < 2U || pos + dlen > total_len) break;

        if (dtype == 4U && dlen >= 9U) {
            /* Interface Descriptor (only take alternate setting 0) */
            uint8_t if_num = g_cfg_buf[pos + 2U];
            uint8_t alt_set = g_cfg_buf[pos + 3U];
            uint8_t if_cls = g_cfg_buf[pos + 5U];
            uint8_t if_sub = g_cfg_buf[pos + 6U];
            uint8_t if_proto = g_cfg_buf[pos + 7U];
            in_hid_if = 0;
            if (alt_set == 0 && if_cls == 3U) {
                uefi_memzero(&cur, sizeof(cur));
                cur.if_num = if_num;
                cur.if_subcls = if_sub;
                cur.if_proto = if_proto;
                if (if_proto == 2U) cur.kind = 2;
                else if (if_proto == 1U) cur.kind = 1;
                else cur.kind = 3; /* Inspect HID Report Descriptor below */
                in_hid_if = 1;
            }
        } else if (dtype == 0x21U && dlen >= 9U && in_hid_if) {
            /* HID Descriptor: capture Report Descriptor length */
            cur.hid_rep_len = (uint16_t)g_cfg_buf[pos + 7U] | ((uint16_t)g_cfg_buf[pos + 8U] << 8);
        } else if (dtype == 5U && dlen >= 7U && in_hid_if) {
            /* Endpoint Descriptor: look for Interrupt IN */
            uint8_t ep_addr = g_cfg_buf[pos + 2U];
            uint8_t ep_attr = g_cfg_buf[pos + 3U];
            uint16_t ep_mps = (uint16_t)g_cfg_buf[pos + 4U] | ((uint16_t)g_cfg_buf[pos + 5U] << 8);
            uint8_t ep_int = g_cfg_buf[pos + 6U];
            if ((ep_addr & 0x80U) != 0 && (ep_attr & 3U) == 3U && cand_cnt < 8U) {
                cur.ep_addr = ep_addr;
                cur.ep_mps = (ep_mps > 0 && ep_mps <= 64U) ? ep_mps : 8U;
                cur.ep_interval = ep_int;
                cands[cand_cnt++] = cur;
                in_hid_if = 0;
            }
        }
        pos = (uint16_t)(pos + dlen);
    }

    if (cand_cnt == 0) {
        return;
    }

    /* SET_CONFIGURATION before issuing class-specific GET_DESCRIPTOR(Report) */
    if (ep0_control_xfer(slot_id, &ep0_ring, 0x00U, 9U, cfg_val, 0U, 0U, NULL) != 0) {
        return;
    }

    /* Inspect HID Report Descriptor for protocol=0 interfaces (and non-boot mice) */
    for (uint32_t i = 0; i < cand_cnt; i++) {
        if (cands[i].kind == 3 || cands[i].kind == 2) {
            uint16_t rlen = cands[i].hid_rep_len;
            if (rlen == 0 || rlen > 512U) rlen = 256U;
            uefi_memzero(g_rep_buf, 512);
            uint32_t got = 0;
            if (ep0_control_xfer_len(slot_id, &ep0_ring, 0x81U, 6U, 0x2200U,
                                     cands[i].if_num, rlen, g_rep_buf, &got) == 0 && got > 0) {
                parse_hid_report_desc(g_rep_buf, got, &cands[i].meta);
                if (cands[i].kind == 3) {
                    if (cands[i].meta.is_mouse) cands[i].kind = 2;
                    else if (cands[i].meta.is_kbd) cands[i].kind = 1;
                    else cands[i].kind = 0;
                }
            } else if (cands[i].kind == 3) {
                cands[i].kind = 0;
            }
        }
    }

    /* Configure selected Interrupt IN endpoints on this device */
    uefi_memzero(in_ctx, 33U * g_ctx_sz);
    uint32_t max_dci = 1U;
    uint32_t add_flags = (1U << 0); /* A0 = Slot Context */

    int bound_m_idx[8];
    int bound_k_idx[8];
    uint32_t new_m_cnt = 0;
    uint32_t new_k_cnt = 0;

    for (uint32_t i = 0; i < cand_cnt; i++) {
        if (cands[i].kind == 2 && g_mouse_ep_count < XHCI_MAX_MOUSE_EPS) {
            uint8_t dci = (uint8_t)(((cands[i].ep_addr & 0x0FU) * 2U) + 1U);
            if ((add_flags & (1U << dci)) != 0) continue;
            if (dci > max_dci) max_dci = dci;
            add_flags |= (1U << dci);

            XhciHidEndpoint *ep = &g_mouse_eps[g_mouse_ep_count];
            uefi_memzero(ep, sizeof(*ep));
            ring_init(&ep->ring, XFER_RING_TRBS);
            ep->buf = (uint8_t *)uefi_dma_alloc(64, 64);
            ep->slot_id = slot_id;
            ep->dci = dci;
            ep->mps = cands[i].ep_mps;
            ep->meta = cands[i].meta;
            ep->active = 1;

            uint32_t *ep_ctx = (uint32_t *)(in_ctx + ((size_t)dci + 1U) * g_ctx_sz);
            uint32_t iv = calc_xhci_interval(speed, cands[i].ep_interval);
            ep_ctx[0] = (iv << 16);
            ep_ctx[1] = ((uint32_t)cands[i].ep_mps << 16) | (7U << 3) | (3U << 1);
            uint64_t rdeq = (uint64_t)(uintptr_t)ep->ring.trbs | 1ULL;
            ep_ctx[2] = (uint32_t)(rdeq & 0xFFFFFFFFU);
            ep_ctx[3] = (uint32_t)(rdeq >> 32);
            ep_ctx[4] = ((uint32_t)cands[i].ep_mps << 16) | 8U;

            bound_m_idx[new_m_cnt++] = (int)i;
            g_mouse_ep_count++;
        } else if (cands[i].kind == 1 && g_kbd_ep_count < XHCI_MAX_KBD_EPS) {
            uint8_t dci = (uint8_t)(((cands[i].ep_addr & 0x0FU) * 2U) + 1U);
            if ((add_flags & (1U << dci)) != 0) continue;
            if (dci > max_dci) max_dci = dci;
            add_flags |= (1U << dci);

            XhciHidEndpoint *ep = &g_kbd_eps[g_kbd_ep_count];
            uefi_memzero(ep, sizeof(*ep));
            ring_init(&ep->ring, XFER_RING_TRBS);
            ep->buf = (uint8_t *)uefi_dma_alloc(64, 64);
            ep->slot_id = slot_id;
            ep->dci = dci;
            ep->mps = cands[i].ep_mps;
            ep->active = 1;

            uint32_t *ep_ctx = (uint32_t *)(in_ctx + ((size_t)dci + 1U) * g_ctx_sz);
            uint32_t iv = calc_xhci_interval(speed, cands[i].ep_interval);
            ep_ctx[0] = (iv << 16);
            ep_ctx[1] = ((uint32_t)cands[i].ep_mps << 16) | (7U << 3) | (3U << 1);
            uint64_t rdeq = (uint64_t)(uintptr_t)ep->ring.trbs | 1ULL;
            ep_ctx[2] = (uint32_t)(rdeq & 0xFFFFFFFFU);
            ep_ctx[3] = (uint32_t)(rdeq >> 32);
            ep_ctx[4] = ((uint32_t)cands[i].ep_mps << 16) | 8U;

            bound_k_idx[new_k_cnt++] = (int)i;
            g_kbd_ep_count++;
        }
    }

    if (new_m_cnt == 0 && new_k_cnt == 0) {
        return;
    }

    uefi_memcpy(slot_ctx, dev_ctx, g_ctx_sz);
    slot_ctx[0] = (slot_ctx[0] & ~(0x1FU << 27)) | ((max_dci & 0x1FU) << 27);
    icc[1] = add_flags;

    if (send_cmd((uint64_t)(uintptr_t)in_ctx, 0,
                 (TRB_CONFIG_EP << 10) | ((uint32_t)slot_id << 24), &cc, NULL) != 0 ||
        cc != 1U) {
        g_mouse_ep_count -= new_m_cnt;
        g_kbd_ep_count -= new_k_cnt;
        for (uint32_t i = g_mouse_ep_count; i < XHCI_MAX_MOUSE_EPS; i++) g_mouse_eps[i].active = 0;
        for (uint32_t i = g_kbd_ep_count; i < XHCI_MAX_KBD_EPS; i++) g_kbd_eps[i].active = 0;
        return;
    }

    /* Finalize HID protocol & queue initial Interrupt IN TRBs */
    uint32_t m_base = g_mouse_ep_count - new_m_cnt;
    for (uint32_t i = 0; i < new_m_cnt; i++) {
        CandHidIf *ci = &cands[bound_m_idx[i]];
        XhciHidEndpoint *ep = &g_mouse_eps[m_base + i];
        int prefer_report = (ci->meta.is_mouse && (ci->ep_mps > 4U || vid == 0x3151U));
        int boot_ok = 0;
        if (!prefer_report && ci->if_subcls == 1U && ci->if_proto == 2U) {
            if (ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0BU, 0U, ci->if_num, 0U, NULL) == 0) {
                boot_ok = 1;
            }
        } else if (ci->if_subcls == 1U) {
            /* Explicitly select Report Protocol (wValue=1) for 2.4G gaming receivers */
            (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0BU, 1U, ci->if_num, 0U, NULL);
        }
        ep->use_report_proto = boot_ok ? 0U : 1U;
        (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0AU, 0U, ci->if_num, 0U, NULL);

        if (!g_info.mouse_bound) {
            g_info.mouse_bound = 1;
            g_info.mouse_slot = slot_id;
            g_info.mouse_dci = ep->dci;
            g_info.mouse_vid = vid;
            g_info.mouse_pid = pid;
            g_info.mouse_mps = ep->mps;
            g_info.mouse_proto = ep->use_report_proto;
        }
        g_info.mouse_ep_count = g_mouse_ep_count;
        queue_hid_trb(ep);
    }

    uint32_t k_base = g_kbd_ep_count - new_k_cnt;
    for (uint32_t i = 0; i < new_k_cnt; i++) {
        CandHidIf *ci = &cands[bound_k_idx[i]];
        XhciHidEndpoint *ep = &g_kbd_eps[k_base + i];
        if (ci->if_subcls == 1U && ci->if_proto == 1U) {
            (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0BU, 0U, ci->if_num, 0U, NULL);
        }
        (void)ep0_control_xfer(slot_id, &ep0_ring, 0x21U, 0x0AU, 0U, ci->if_num, 0U, NULL);

        if (!g_info.kbd_bound) {
            g_info.kbd_bound = 1;
            g_info.kbd_slot = slot_id;
            g_info.kbd_dci = ep->dci;
            g_info.kbd_vid = vid;
            g_info.kbd_pid = pid;
            g_info.kbd_mps = ep->mps;
        }
        g_info.kbd_ep_count = g_kbd_ep_count;
        queue_hid_trb(ep);
    }

    if (log_idx < XHCI_MAX_DEV_LOG) {
        if (new_m_cnt > 0 && new_k_cnt > 0) g_info.dev_log[log_idx].kind = 3U;
        else if (new_m_cnt > 0) g_info.dev_log[log_idx].kind = 2U;
        else if (new_k_cnt > 0) g_info.dev_log[log_idx].kind = 1U;
    }
}

static void scan_root_hub_ports(void) {
    /* Ensure port power (PP bit 9) is asserted on all root hub ports */
    int powered_any = 0;
    for (uint32_t p = 1U; p <= g_info.max_ports; p++) {
        uintptr_t portsc_addr = g_op_base + 0x400U + (uintptr_t)(p - 1U) * 0x10U;
        uint32_t sc = uefi_mmio_r32(portsc_addr);
        if ((sc & (1U << 9)) == 0) {
            uefi_mmio_w32(portsc_addr, (1U << 9));
            powered_any = 1;
        }
    }
    uefi_delay_us(powered_any ? 60000U : 15000U);

    for (uint32_t p = 1U; p <= g_info.max_ports; p++) {
        if (g_progress_cb) {
            g_progress_cb(p, g_info.max_ports);
        }
        uintptr_t portsc_addr = g_op_base + 0x400U + (uintptr_t)(p - 1U) * 0x10U;
        uint32_t sc = uefi_mmio_r32(portsc_addr);
        if ((sc & 1U) == 0) continue; /* CCS == 0 */

        g_info.active_ports++;
        uint32_t speed = (sc >> 10) & 0xFU;

        /* Reset USB2 ports or any port not yet enabled (PED == 0) */
        if ((sc & (1U << 1)) == 0) {
            /* Preserve PP (bit 9), clear RW1C by writing 0, assert PR (bit 4) */
            uefi_mmio_w32(portsc_addr, (sc & (1U << 9)) | (1U << 4));
            for (uint32_t t = 0; t < 250U; t++) {
                uefi_delay_us(1000);
                sc = uefi_mmio_r32(portsc_addr);
                /* CRITICAL FIX: Wait until PR (bit 4) actually clears! */
                if ((sc & (1U << 4)) == 0 && ((sc & (1U << 21)) != 0 || (sc & (1U << 1)) != 0)) {
                    break;
                }
            }
            /* Clear RW1C change bits (CSC=17, PEC=18, WRC=19, OCC=20, PRC=21, PLC=22) */
            sc = uefi_mmio_r32(portsc_addr);
            uefi_mmio_w32(portsc_addr, (sc & (1U << 9)) | (0x3FU << 17));
            /* USB 2.0 spec TRSTRCY >= 10ms (12ms for fast boot + 2.4G dongle stability) */
            uefi_delay_us(12000);
            sc = uefi_mmio_r32(portsc_addr);
            speed = (sc >> 10) & 0xFU;
        }
        if ((sc & (1U << 1)) != 0 && speed > 0) {
            enumerate_device(p, 0U, speed, 0U, 0U, 0);
        }
    }
}

static int init_single_controller(const XhciPciLoc *loc, uint32_t total_controllers) {
    uefi_memzero(&g_info, sizeof(g_info));
    uefi_memzero(g_mouse_eps, sizeof(g_mouse_eps));
    uefi_memzero(g_kbd_eps, sizeof(g_kbd_eps));
    g_mouse_ep_count = 0;
    g_kbd_ep_count = 0;

    g_info.found = 1;
    g_info.controller_count = total_controllers;
    g_info.pci_bus = loc->bus;
    g_info.pci_dev = loc->dev;
    g_info.pci_func = loc->func;
    g_info.vendor_id = loc->vid;
    g_info.device_id = loc->pid;
    g_info.bar0 = loc->bar0;

    /* Enable Memory Space (bit 1) + Bus Master (bit 2) */
    uint32_t cmd = pci_r32(loc->bus, loc->dev, loc->func, 0x04);
    cmd |= 0x06U;
    pci_w32(loc->bus, loc->dev, loc->func, 0x04, cmd);

    g_cap_base = (uintptr_t)loc->bar0;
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

    /* BIOS/OS Handoff (Extended Capability ID=1 USBLEGSUP) */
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
            uint32_t legctl = uefi_mmio_r32(g_cap_base + xecp + 4U);
            uefi_mmio_w32(g_cap_base + xecp + 4U, (legctl & 0x000E0000U) | 0xE0000000U);
            break;
        }
        uint32_t next = ((reg >> 8) & 0xFFU) << 2;
        if (next == 0) break;
        xecp += next;
    }

    /* Halt & Reset xHCI Controller */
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

    /* Configure MaxSlotsEn, DCBAA, and Scratchpad Buffers */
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

    /* Command Ring & Event Ring */
    ring_init(&g_cmd_ring, CMD_RING_TRBS);
    uefi_mmio_w64(g_op_base + 0x18U, (uint64_t)(uintptr_t)g_cmd_ring.trbs | 1ULL);

    g_evt_ring = (XhciTrb *)uefi_dma_alloc(EVT_RING_TRBS * sizeof(XhciTrb), 64);
    g_evt_deq = 0;
    g_evt_ccs = 1;
    XhciErstEntry *erst = (XhciErstEntry *)uefi_dma_alloc(sizeof(XhciErstEntry), 64);
    erst[0].ring_base = (uint64_t)(uintptr_t)g_evt_ring;
    erst[0].ring_size = EVT_RING_TRBS;
    erst[0].rsvd = 0;

    uefi_mmio_w32(g_rt_base + 0x20U + 0x08U, 1U);
    uefi_mmio_w64(g_rt_base + 0x20U + 0x18U, (uint64_t)(uintptr_t)g_evt_ring);
    uefi_mmio_w64(g_rt_base + 0x20U + 0x10U, (uint64_t)(uintptr_t)erst);
    uefi_mmio_w32(g_rt_base + 0x20U + 0x00U, 0x03U); /* Clear IP + IE=1 */

    /* Clear any pending USBSTS events and Start xHCI Controller (RS=1, INTE=1) */
    uefi_mmio_w32(g_op_base + 0x04U, 0x1CU);
    uefi_mmio_w32(g_op_base + 0x00U, 0x05U);
    for (uint32_t t = 0; t < 200U; t++) {
        if ((uefi_mmio_r32(g_op_base + 0x04U) & 1U) == 0) break;
        uefi_delay_us(1000);
    }
    g_info.initialized = 1;

    scan_root_hub_ports();
    return 0;
}

static XhciPciLoc g_controllers[XHCI_MAX_CONTROLLERS];
static uint32_t g_ctrl_count = 0;
static uint32_t g_active_ctrl_idx = 0;

int xhci_init(XhciInfo *info_out) {
    uefi_memzero(&g_info, sizeof(g_info));
    g_ctrl_count = 0;
    g_active_ctrl_idx = 0;

    if (!g_cfg_buf) g_cfg_buf = (uint8_t *)uefi_dma_alloc(2048, 64);
    if (!g_rep_buf) g_rep_buf = (uint8_t *)uefi_dma_alloc(512, 64);

    /* Scan PCI buses for all xHCI Host Controllers (class=0x0C, subclass=0x03, prog_if=0x30) */
    for (uint32_t bus = 0; bus < 256U && g_ctrl_count < XHCI_MAX_CONTROLLERS; bus++) {
        for (uint32_t dev = 0; dev < 32U && g_ctrl_count < XHCI_MAX_CONTROLLERS; dev++) {
            uint32_t id0 = pci_r32((uint8_t)bus, (uint8_t)dev, 0, 0x00);
            if ((id0 & 0xFFFFU) == 0xFFFFU) continue;
            uint32_t hdr = pci_r32((uint8_t)bus, (uint8_t)dev, 0, 0x0C);
            uint32_t max_func = ((hdr >> 16) & 0x80U) ? 8U : 1U;
            for (uint32_t func = 0; func < max_func && g_ctrl_count < XHCI_MAX_CONTROLLERS; func++) {
                uint32_t id = pci_r32((uint8_t)bus, (uint8_t)dev, (uint8_t)func, 0x00);
                if ((id & 0xFFFFU) == 0xFFFFU) continue;
                uint32_t cls = pci_r32((uint8_t)bus, (uint8_t)dev, (uint8_t)func, 0x08);
                uint8_t base_cls = (uint8_t)(cls >> 24);
                uint8_t sub_cls = (uint8_t)((cls >> 16) & 0xFFU);
                uint8_t prog_if = (uint8_t)((cls >> 8) & 0xFFU);
                if (base_cls == 0x0CU && sub_cls == 0x03U && prog_if == 0x30U) {
                    uint32_t bar0_lo = pci_r32((uint8_t)bus, (uint8_t)dev, (uint8_t)func, 0x10);
                    uint64_t bar0 = (uint64_t)(bar0_lo & ~0x0FU);
                    if (((bar0_lo >> 1) & 3U) == 2U) {
                        uint32_t bar0_hi = pci_r32((uint8_t)bus, (uint8_t)dev, (uint8_t)func, 0x14);
                        bar0 |= ((uint64_t)bar0_hi << 32);
                    }
                    if (bar0 != 0) {
                        XhciPciLoc *c = &g_controllers[g_ctrl_count++];
                        c->bus = (uint8_t)bus;
                        c->dev = (uint8_t)dev;
                        c->func = (uint8_t)func;
                        c->vid = (uint16_t)(id & 0xFFFFU);
                        c->pid = (uint16_t)(id >> 16);
                        c->bar0 = bar0;
                    }
                }
            }
        }
    }

    if (g_ctrl_count == 0) {
        if (info_out) *info_out = g_info;
        return -1;
    }

    /* Prefer PCH xHCI (often later device like 00:14.0 on Intel) or whichever finds a mouse!
     * Probe controllers in reverse order first (00:14.0 before 00:0D.0 TCSS) and stop as soon
     * as we bind a mouse; otherwise keep the one with the most active ports.
     */
    uint32_t best_idx = g_ctrl_count - 1U;
    uint32_t best_ports = 0;
    for (uint32_t step = 0; step < g_ctrl_count; step++) {
        uint32_t idx = g_ctrl_count - 1U - step;
        (void)init_single_controller(&g_controllers[idx], g_ctrl_count);
        if (g_info.mouse_bound) {
            g_active_ctrl_idx = idx;
            if (info_out) *info_out = g_info;
            return 0;
        }
        if (g_info.active_ports >= best_ports) {
            best_ports = g_info.active_ports;
            best_idx = idx;
        }
    }

    /* Re-select best controller if no mouse was found on the last probed one */
    if (best_idx != 0U) {
        (void)init_single_controller(&g_controllers[best_idx], g_ctrl_count);
    }
    g_active_ctrl_idx = best_idx;
    if (info_out) *info_out = g_info;
    return 0;
}

int xhci_rescan(XhciInfo *info_out) {
    if (g_ctrl_count == 0) {
        return xhci_init(info_out);
    }
    (void)init_single_controller(&g_controllers[g_active_ctrl_idx], g_ctrl_count);
    if (!g_info.mouse_bound && g_ctrl_count > 1U) {
        for (uint32_t i = 0; i < g_ctrl_count; i++) {
            if (i == g_active_ctrl_idx) continue;
            (void)init_single_controller(&g_controllers[i], g_ctrl_count);
            if (g_info.mouse_bound) {
                g_active_ctrl_idx = i;
                break;
            }
        }
    }
    if (info_out) *info_out = g_info;
    return 0;
}

void xhci_poll_hid(xhci_hid_report_cb mouse_cb, xhci_hid_report_cb kbd_cb) {
    if (!g_info.initialized) return;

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
            int handled = 0;
            for (uint32_t i = 0; i < g_mouse_ep_count; i++) {
                XhciHidEndpoint *ep = &g_mouse_eps[i];
                if (ep->active && slot == ep->slot_id && dci == ep->dci) {
                    uint32_t xfer_len = (ep->mps > rem) ? (ep->mps - rem) : 0U;
                    if (mouse_cb && xfer_len >= 3U) {
                        uint8_t norm[4];
                        if (normalize_mouse_report(ep, ep->buf, xfer_len, norm)) {
                            mouse_cb(norm, 4U);
                        }
                    }
                    queue_hid_trb(ep);
                    handled = 1;
                    break;
                }
            }
            if (!handled) {
                for (uint32_t i = 0; i < g_kbd_ep_count; i++) {
                    XhciHidEndpoint *ep = &g_kbd_eps[i];
                    if (ep->active && slot == ep->slot_id && dci == ep->dci) {
                        uint32_t xfer_len = (ep->mps > rem) ? (ep->mps - rem) : 0U;
                        if (kbd_cb && xfer_len >= 8U) {
                            kbd_cb(ep->buf, xfer_len);
                        }
                        queue_hid_trb(ep);
                        break;
                    }
                }
            }
        } else if (type == TRB_TRANSFER_EVT && cc != 1U && cc != 13U) {
            g_info.xfer_err_cnt++;
            g_info.last_err_cc = cc;
            for (uint32_t i = 0; i < g_mouse_ep_count; i++) {
                XhciHidEndpoint *ep = &g_mouse_eps[i];
                if (ep->active && slot == ep->slot_id && dci == ep->dci) {
                    if (cc == 6U || cc == 4U) {
                        uint32_t rcc = 0;
                        (void)send_cmd(0, 0, (TRB_RESET_EP << 10) | ((uint32_t)dci << 16) | ((uint32_t)slot << 24), &rcc, NULL);
                        uint64_t deq = (uint64_t)(uintptr_t)&ep->ring.trbs[ep->ring.enq] | (ep->ring.pcs ? 1ULL : 0ULL);
                        (void)send_cmd(deq, 0, (TRB_SET_TR_DEQ << 10) | ((uint32_t)dci << 16) | ((uint32_t)slot << 24), &rcc, NULL);
                    }
                    queue_hid_trb(ep);
                    break;
                }
            }
        }
    }
}

const XhciInfo *xhci_get_info(void) {
    return &g_info;
}
