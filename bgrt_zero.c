#include <stddef.h>
#include <stdint.h>

typedef uint64_t EFI_STATUS;
typedef void    *EFI_HANDLE;

#define EFI_SUCCESS 0ULL

/* --- Minimalne definicje UEFI (x86_64) --- */

typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} EFI_GUID;

typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct {
    EFI_GUID VendorGuid;
    void    *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef struct {
    EFI_TABLE_HEADER         Hdr;
    uint16_t                *FirmwareVendor;
    uint32_t                 FirmwareRevision;
    EFI_HANDLE               ConsoleInHandle;
    void                    *ConIn;
    EFI_HANDLE               ConsoleOutHandle;
    void                    *ConOut;
    EFI_HANDLE               StandardErrorHandle;
    void                    *StdErr;
    void                    *RuntimeServices;
    void                    *BootServices;
    uint64_t                 NumberOfTableEntries;
    EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;

_Static_assert(offsetof(EFI_SYSTEM_TABLE, NumberOfTableEntries) == 104, "Zly offset NumberOfTableEntries");
_Static_assert(offsetof(EFI_SYSTEM_TABLE, ConfigurationTable) == 112, "Zly offset ConfigurationTable");
_Static_assert(sizeof(EFI_CONFIGURATION_TABLE) == 24, "Zly rozmiar EFI_CONFIGURATION_TABLE");

/* --- Struktury ACPI (pakowane do 1 bajta) --- */

typedef struct __attribute__((packed)) {
    char     Signature[8]; /* "RSD PTR " */
    uint8_t  Checksum;
    char     OemId[6];
    uint8_t  Revision;     /* 0 = ACPI 1.0, >= 2 = ACPI 2.0+ */
    uint32_t RsdtAddress;
    uint32_t Length;
    uint64_t XsdtAddress;
    uint8_t  ExtendedChecksum;
    uint8_t  Reserved[3];
} ACPI_RSDP;

typedef struct __attribute__((packed)) {
    char     Signature[4];
    uint32_t Length;
    uint8_t  Revision;
    uint8_t  Checksum;
    char     OemId[6];
    char     OemTableId[8];
    uint32_t OemRevision;
    uint32_t CreatorId;
    uint32_t CreatorRevision;
} ACPI_SDT_HEADER;

typedef struct __attribute__((packed)) {
    ACPI_SDT_HEADER Header;
    uint16_t        Version;
    uint8_t         Status; /* Bit 0 = Displayed, bity 1..2 = orientacja */
    uint8_t         ImageType;
    uint64_t        ImageAddress;
    uint32_t        ImageOffsetX;
    uint32_t        ImageOffsetY;
} ACPI_BGRT;

_Static_assert(sizeof(ACPI_RSDP) == 36, "Zly rozmiar ACPI_RSDP");
_Static_assert(sizeof(ACPI_SDT_HEADER) == 36, "Zly rozmiar ACPI_SDT_HEADER");
_Static_assert(sizeof(ACPI_BGRT) == 56, "Zly rozmiar ACPI_BGRT");
_Static_assert(offsetof(ACPI_BGRT, Status) == 38, "Zly offset BGRT.Status");

static const EFI_GUID ACPI_20_GUID = {
    0x8868e871u, 0xe4f1u, 0x11d3u,
    { 0xbcu, 0x22u, 0x00u, 0x80u, 0xc7u, 0x3cu, 0x88u, 0x81u }
};

static const EFI_GUID ACPI_10_GUID = {
    0xeb9d2d30u, 0x2d88u, 0x11d3u,
    { 0x9au, 0x16u, 0x00u, 0x90u, 0x27u, 0x3fu, 0xc1u, 0x4du }
};

/* Funkcje pomocnicze bez zaleznosci od libc (memcmp/memcpy nie istnieja w -nodefaultlib) */

static int bytes_equal(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < len; i++) {
        if (pa[i] != pb[i]) {
            return 0;
        }
    }
    return 1;
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)read_u32_le(p)
         | ((uint64_t)read_u32_le(p + 4) << 32);
}

static void patch_bgrt(ACPI_SDT_HEADER *hdr) {
    if (!hdr || !bytes_equal(hdr->Signature, "BGRT", 4)) {
        return;
    }
    if (hdr->Length < sizeof(ACPI_BGRT) || hdr->Length > 4096u) {
        return;
    }

    ACPI_BGRT *bgrt = (ACPI_BGRT *)hdr;
    if ((bgrt->Status & 0x01u) == 0) {
        return; /* Bit 0 jest juz wyzerowany */
    }

    bgrt->Status &= (uint8_t)~0x01u;

    /* Przeliczenie 8-bitowej sumy kontrolnej calej tablicy */
    bgrt->Header.Checksum = 0;
    uint8_t sum = 0;
    const uint8_t *bytes = (const uint8_t *)bgrt;
    for (uint32_t i = 0; i < bgrt->Header.Length; i++) {
        sum = (uint8_t)(sum + bytes[i]);
    }
    bgrt->Header.Checksum = (uint8_t)(0u - sum);
}

static void process_rsdp(const ACPI_RSDP *rsdp) {
    if (!rsdp || !bytes_equal(rsdp->Signature, "RSD PTR ", 8)) {
        return;
    }

    /* ACPI 2.0+: XSDT zawiera 64-bitowe wskazniki (nie sa wyrownane do 8 bajtow, bo naglowek ma 36 B) */
    if (rsdp->Revision >= 2 && rsdp->XsdtAddress != 0) {
        const ACPI_SDT_HEADER *xsdt = (const ACPI_SDT_HEADER *)(uintptr_t)rsdp->XsdtAddress;
        if (bytes_equal(xsdt->Signature, "XSDT", 4) && xsdt->Length >= sizeof(ACPI_SDT_HEADER)) {
            uint32_t count = (xsdt->Length - (uint32_t)sizeof(ACPI_SDT_HEADER)) / 8u;
            const uint8_t *entries = (const uint8_t *)xsdt + sizeof(ACPI_SDT_HEADER);
            for (uint32_t i = 0; i < count; i++) {
                uint64_t addr = read_u64_le(entries + i * 8u);
                if (addr != 0) {
                    patch_bgrt((ACPI_SDT_HEADER *)(uintptr_t)addr);
                }
            }
        }
    }

    /* Zapasowo RSDT (32-bitowe wskazniki) na wypadek osobnej kopii tablicy */
    if (rsdp->RsdtAddress != 0) {
        const ACPI_SDT_HEADER *rsdt = (const ACPI_SDT_HEADER *)(uintptr_t)rsdp->RsdtAddress;
        if (bytes_equal(rsdt->Signature, "RSDT", 4) && rsdt->Length >= sizeof(ACPI_SDT_HEADER)) {
            uint32_t count = (rsdt->Length - (uint32_t)sizeof(ACPI_SDT_HEADER)) / 4u;
            const uint8_t *entries = (const uint8_t *)rsdt + sizeof(ACPI_SDT_HEADER);
            for (uint32_t i = 0; i < count; i++) {
                uint32_t addr = read_u32_le(entries + i * 4u);
                if (addr != 0) {
                    patch_bgrt((ACPI_SDT_HEADER *)(uintptr_t)addr);
                }
            }
        }
    }
}

EFI_STATUS efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    (void)ImageHandle;

    if (!SystemTable || !SystemTable->ConfigurationTable) {
        return EFI_SUCCESS;
    }

    for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; i++) {
        const EFI_CONFIGURATION_TABLE *cfg = &SystemTable->ConfigurationTable[i];
        if (bytes_equal(&cfg->VendorGuid, &ACPI_20_GUID, sizeof(EFI_GUID)) ||
            bytes_equal(&cfg->VendorGuid, &ACPI_10_GUID, sizeof(EFI_GUID))) {
            process_rsdp((const ACPI_RSDP *)cfg->VendorTable);
        }
    }

    return EFI_SUCCESS;
}
