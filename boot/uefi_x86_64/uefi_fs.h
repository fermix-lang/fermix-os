/* Minimal UEFI 2.x SimpleFileSystem / LoadedImage / BootInfo handoff contract.
 * Kept strictly < 8 KiB per P3 boot/ governance gate.
 */
#ifndef FERMIX_UEFI_FS_H
#define FERMIX_UEFI_FS_H

#include "uefi_types.h"

#define EFI_FILE_MODE_READ 0x0000000000000001ULL

#define FERMIX_AA_FONT_SIZE 15U
#define FERMIX_AA_FONT_HEIGHT 18
#define FERMIX_AA_FONT_BASELINE 14U

typedef struct {
    uint32_t Revision;
    EFI_HANDLE ParentHandle;
    EFI_SYSTEM_TABLE *SystemTable;
    EFI_HANDLE DeviceHandle;
    void *FilePath;
    void *Reserved;
    uint32_t LoadOptionsSize;
    void *LoadOptions;
    void *ImageBase;
    uint64_t ImageSize;
    EFI_MEMORY_TYPE ImageCodeType;
    EFI_MEMORY_TYPE ImageDataType;
    void *Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct {
    uint64_t Size;
    uint64_t FileSize;
    uint64_t PhysicalSize;
    EFI_TIME CreateTime;
    EFI_TIME LastAccessTime;
    EFI_TIME ModificationTime;
    uint64_t Attribute;
    CHAR16 FileName[1];
} EFI_FILE_INFO;

typedef struct EFI_FILE_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS(EFIAPI *Open)(struct EFI_FILE_PROTOCOL *This, struct EFI_FILE_PROTOCOL **NewHandle,
                             CHAR16 *FileName, uint64_t OpenMode, uint64_t Attributes);
    EFI_STATUS(EFIAPI *Close)(struct EFI_FILE_PROTOCOL *This);
    void *Delete;
    EFI_STATUS(EFIAPI *Read)(struct EFI_FILE_PROTOCOL *This, uint64_t *BufferSize, void *Buffer);
    void *Write;
    void *GetPosition;
    void *SetPosition;
    EFI_STATUS(EFIAPI *GetInfo)(struct EFI_FILE_PROTOCOL *This, EFI_GUID *InformationType,
                                uint64_t *BufferSize, void *Buffer);
} EFI_FILE_PROTOCOL;

typedef struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    uint64_t Revision;
    EFI_STATUS(EFIAPI *OpenVolume)(struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This,
                                   EFI_FILE_PROTOCOL **Root);
} EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

/* Explicit ExitBootServices handoff record so PMM never reclaims EfiLoaderData assets. */
typedef struct {
    uint64_t assets_phys_addr;
    uint64_t assets_size;
    uint64_t assets_pages;
    uint32_t assets_crc32;
    uint32_t assets_entry_count;
    uint32_t assets_mem_type;
    uint32_t assets_valid;
    uint32_t assets_err;
} FermixBootInfo;

/* Portable 16-byte 8-byte-aligned glyph record inside `FMXAAFT\0` binary assets. */
typedef struct {
    uint32_t codepoint;
    uint32_t data_off;
    uint8_t w;
    uint8_t h;
    int8_t xoff;
    int8_t yoff;
    uint8_t advance;
    uint8_t pad[3];
} AaGlyph;

#endif /* FERMIX_UEFI_FS_H */
