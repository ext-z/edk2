#pragma once

#include <Uefi.h>
#include "ElfTypes.h"

// ========================================
// Configuration
// ========================================

#define ELF_MAX_LOAD_SEGMENTS 32

// ========================================
// Loaded Segment Information
// ========================================

typedef struct
{
    EFI_PHYSICAL_ADDRESS BaseAddress;
    UINTN NumberOfPages;

} ELF_LOADED_SEGMENT;

// ========================================
// ELF Load Result
// ========================================

typedef struct
{
    EFI_PHYSICAL_ADDRESS EntryPoint;

    UINTN SegmentCount;

    ELF_LOADED_SEGMENT Segments[ELF_MAX_LOAD_SEGMENTS];

    BOOLEAN Loaded;

} ELF_LOAD_RESULT;

// ========================================
// Function Declarations
// ========================================

// Load an ELF64 executable into physical memory.
//
// BootServices:
//     UEFI Boot Services.
//
// FileBuffer:
//     Pointer to the complete ELF file.
//
// FileSize:
//     Size of the ELF file in bytes.
//
// Result:
//     Receives the loaded kernel information.
//
// Returns:
//     EFI_SUCCESS on success.
//     EFI_STATUS error on failure.

EFI_STATUS
ElfLoadKernel(
    IN EFI_BOOT_SERVICES *BootServices,
    IN CONST VOID *FileBuffer,
    IN UINTN FileSize,
    OUT ELF_LOAD_RESULT *Result
);

// ========================================
// Release Loaded Kernel
// ========================================

EFI_STATUS
ElfUnloadKernel(
    IN EFI_BOOT_SERVICES *BootServices,
    IN OUT ELF_LOAD_RESULT *Result
);
