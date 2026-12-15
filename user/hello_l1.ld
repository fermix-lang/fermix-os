/* Fermix OS (Issue #23 · L1) — Strict W^X static ELF64 linker script.
 * Maps .text + .rodata into a single page-aligned RX (PF_R | PF_X) PT_LOAD
 * segment at canonical userland VA 0x40000000 (isolated PDPT[1] in vmm.fmx).
 */

ENTRY(_start)

PHDRS {
    text PT_LOAD FILEHDR PHDRS FLAGS(5); /* PF_R | PF_X */
}

SECTIONS {
    . = 0x40000000 + SIZEOF_HEADERS;
    .text : { *(.text*) } :text
    .rodata : { *(.rodata*) } :text
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
