/* Fermix OS UEFI x86_64 — xHCI USB 3.x Host Controller, USB Hub & Composite HID Driver */
#ifndef FERMIX_UEFI_XHCI_H
#define FERMIX_UEFI_XHCI_H

#include <stdint.h>

typedef void (*xhci_hid_report_cb)(const uint8_t *report, uint32_t len);
typedef void (*xhci_progress_cb)(uint32_t step, uint32_t total);

#define XHCI_MAX_DEV_LOG 8U

typedef struct {
    uint8_t port;
    uint8_t hub_port;
    uint8_t speed;
    uint8_t dev_class;
    uint16_t vid;
    uint16_t pid;
    uint8_t kind; /* 0=other, 1=kbd, 2=mouse, 3=kbd+mouse, 4=hub */
} XhciDevSummary;

typedef struct {
    int found;
    int initialized;
    uint32_t controller_count;
    uint8_t pci_bus;
    uint8_t pci_dev;
    uint8_t pci_func;
    uint16_t vendor_id;
    uint16_t device_id;
    uint64_t bar0;
    uint32_t max_slots;
    uint32_t max_ports;
    uint32_t context_size;
    uint32_t active_ports;
    uint32_t hubs_found;
    uint32_t devices_enumerated;
    int bios_handoff_ok;
    int mouse_bound;
    uint32_t mouse_ep_count;
    uint8_t mouse_slot;
    uint8_t mouse_dci;
    uint16_t mouse_vid;
    uint16_t mouse_pid;
    uint16_t mouse_mps;
    uint8_t mouse_proto; /* 0=boot, 1=report */
    int kbd_bound;
    uint32_t kbd_ep_count;
    uint8_t kbd_slot;
    uint8_t kbd_dci;
    uint16_t kbd_vid;
    uint16_t kbd_pid;
    uint16_t kbd_mps;
    uint64_t events_processed;
    uint32_t xfer_err_cnt;
    uint32_t last_err_cc;
    uint32_t hub_cfg_cc;
    uint32_t dev_log_count;
    XhciDevSummary dev_log[XHCI_MAX_DEV_LOG];
} XhciInfo;

void xhci_set_progress_cb(xhci_progress_cb cb);
int xhci_init(XhciInfo *info_out);
int xhci_rescan(XhciInfo *info_out);
void xhci_poll_hid(xhci_hid_report_cb mouse_cb, xhci_hid_report_cb kbd_cb);
const XhciInfo *xhci_get_info(void);

#endif
