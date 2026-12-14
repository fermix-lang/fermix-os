/* Fermix OS UEFI x86_64 — xHCI USB 3.x Host Controller & Composite HID Driver */
#ifndef FERMIX_UEFI_XHCI_H
#define FERMIX_UEFI_XHCI_H

#include <stdint.h>

typedef void (*xhci_hid_report_cb)(const uint8_t *report, uint32_t len);

typedef struct {
    int found;
    int initialized;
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
    int bios_handoff_ok;
    int mouse_bound;
    uint8_t mouse_slot;
    uint8_t mouse_dci;
    uint16_t mouse_vid;
    uint16_t mouse_pid;
    uint16_t mouse_mps;
    int kbd_bound;
    uint8_t kbd_slot;
    uint8_t kbd_dci;
    uint16_t kbd_vid;
    uint16_t kbd_pid;
    uint16_t kbd_mps;
    uint64_t events_processed;
} XhciInfo;

int xhci_init(XhciInfo *info_out);
void xhci_poll_hid(xhci_hid_report_cb mouse_cb, xhci_hid_report_cb kbd_cb);
const XhciInfo *xhci_get_info(void);

#endif
