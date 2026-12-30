#include <Uefi.h>

#include <Library/UefiLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/BaseLib.h>

#include <Protocol/GraphicsOutput.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>

#include <Guid/FileInfo.h>

#include <elf/ElfLoader.h>
#include "../include/boot-info.h"

// ========================================
// Configuration
// ========================================

#define KERNEL_FILE_PATH L"\\EFI\\BOOT\\A-Kernel.elf"

// Memory map buffer: 1 MiB
#define MEMORY_MAP_BUFFER_SIZE (1024 * 1024)

// Maximum ExitBootServices attempts
#define EXIT_BOOT_SERVICES_MAX_ATTEMPTS 8

// ========================================
// Kernel Entry Definition
// ========================================

// Custom Appendix kernel entry contract:
//
// RCX = BootInfo pointer
// ABI = Microsoft x64 ABI (EFIAPI)
//
// entry.S converts RCX to RDI before
// calling kernel_main() using SysV ABI.

typedef VOID (EFIAPI *KERNEL_ENTRY)(
    IN BootInfo *BootInfo
);

// ========================================
// Load Kernel From Disk
// ========================================

STATIC
EFI_STATUS
LoadKernelFromDisk(
    IN EFI_HANDLE ImageHandle,
    IN EFI_SYSTEM_TABLE *SystemTable,
    OUT ELF_LOAD_RESULT *LoadResult
)
{
    EFI_STATUS Status;

    EFI_LOADED_IMAGE_PROTOCOL *LoadedImage = NULL;

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *FileSystem = NULL;

    EFI_FILE_PROTOCOL *Root = NULL;
    EFI_FILE_PROTOCOL *KernelFile = NULL;

    EFI_FILE_INFO *FileInfo = NULL;

    UINTN FileInfoSize = 0;

    UINT64 FileSize;

    UINTN ReadSize;

    VOID *FileBuffer = NULL;

    if (LoadResult == NULL)
    {
        return EFI_INVALID_PARAMETER;
    }

    ZeroMem(LoadResult, sizeof(ELF_LOAD_RESULT));

    // ------------------------------------
    // Get Loaded Image Protocol
    // ------------------------------------

    Status = SystemTable->BootServices->HandleProtocol(
        ImageHandle,
        &gEfiLoadedImageProtocolGuid,
        (VOID **)&LoadedImage
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Loaded Image Protocol failed: %r\n", Status);
        goto Cleanup;
    }

    // ------------------------------------
    // Get File System Protocol
    // ------------------------------------

    Status = SystemTable->BootServices->HandleProtocol(
        LoadedImage->DeviceHandle,
        &gEfiSimpleFileSystemProtocolGuid,
        (VOID **)&FileSystem
    );

    if (EFI_ERROR(Status))
    {
        Print(L"File System Protocol failed: %r\n", Status);
        goto Cleanup;
    }

    // ------------------------------------
    // Open Volume
    // ------------------------------------

    Status = FileSystem->OpenVolume(
        FileSystem,
        &Root
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Open Volume failed: %r\n", Status);
        goto Cleanup;
    }

    // ------------------------------------
    // Open Kernel ELF
    // ------------------------------------

    Status = Root->Open(
        Root,
        &KernelFile,
        KERNEL_FILE_PATH,
        EFI_FILE_MODE_READ,
        0
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Kernel file open failed: %r\n", Status);
        goto Cleanup;
    }

    Print(L"Kernel file opened successfully.\n");

    // ------------------------------------
    // Get File Information Size
    // ------------------------------------

    Status = KernelFile->GetInfo(
        KernelFile,
        &gEfiFileInfoGuid,
        &FileInfoSize,
        NULL
    );

    if (Status != EFI_BUFFER_TOO_SMALL)
    {
        if (!EFI_ERROR(Status))
        {
            Status = EFI_LOAD_ERROR;
        }

        Print(L"File information query failed: %r\n", Status);
        goto Cleanup;
    }

    // ------------------------------------
    // Allocate File Information Buffer
    // ------------------------------------

    Status = SystemTable->BootServices->AllocatePool(
        EfiLoaderData,
        FileInfoSize,
        (VOID **)&FileInfo
    );

    if (EFI_ERROR(Status))
    {
        Print(L"File information allocation failed: %r\n", Status);
        goto Cleanup;
    }

    // ------------------------------------
    // Get File Information
    // ------------------------------------

    Status = KernelFile->GetInfo(
        KernelFile,
        &gEfiFileInfoGuid,
        &FileInfoSize,
        FileInfo
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Get File Information failed: %r\n", Status);
        goto Cleanup;
    }

    FileSize = FileInfo->FileSize;

    Print(L"Kernel file size: %lu bytes\n", FileSize);

    if (FileSize == 0 || FileSize > MAX_UINTN)
    {
        Status = EFI_LOAD_ERROR;
        Print(L"Invalid kernel file size.\n");
        goto Cleanup;
    }

    // ------------------------------------
    // Allocate File Buffer
    // ------------------------------------

    Status = SystemTable->BootServices->AllocatePool(
        EfiLoaderData,
        (UINTN)FileSize,
        &FileBuffer
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Kernel buffer allocation failed: %r\n", Status);
        goto Cleanup;
    }

    // ------------------------------------
    // Read Kernel File
    // ------------------------------------

    ReadSize = (UINTN)FileSize;

    Status = KernelFile->Read(
        KernelFile,
        &ReadSize,
        FileBuffer
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Kernel file read failed: %r\n", Status);
        goto Cleanup;
    }

    if (ReadSize != (UINTN)FileSize)
    {
        Status = EFI_DEVICE_ERROR;
        Print(L"Incomplete kernel file read.\n");
        goto Cleanup;
    }

    Print(L"Kernel file read successfully.\n");

    // ------------------------------------
    // Close File Handles
    // ------------------------------------

    KernelFile->Close(KernelFile);
    KernelFile = NULL;

    Root->Close(Root);
    Root = NULL;

    // ------------------------------------
    // Load ELF Kernel
    // ------------------------------------

    Print(L"\nLoading ELF kernel...\n");

    Status = ElfLoadKernel(
        SystemTable->BootServices,
        FileBuffer,
        (UINTN)FileSize,
        LoadResult
    );

    if (EFI_ERROR(Status))
    {
        Print(L"ELF loading failed: %r\n", Status);
        goto Cleanup;
    }

    Print(L"ELF kernel loaded successfully.\n");

Cleanup:

    if (KernelFile != NULL)
    {
        KernelFile->Close(KernelFile);
    }

    if (Root != NULL)
    {
        Root->Close(Root);
    }

    if (FileInfo != NULL)
    {
        SystemTable->BootServices->FreePool(FileInfo);
    }

    if (FileBuffer != NULL)
    {
        SystemTable->BootServices->FreePool(FileBuffer);
    }

    return Status;
}

// ========================================
// UEFI Main
// ========================================

EFI_STATUS
EFIAPI
UefiMain(
    IN EFI_HANDLE ImageHandle,
    IN EFI_SYSTEM_TABLE *SystemTable
)
{
    EFI_STATUS Status;

    EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;

    BootInfo *KernelBootInfo = NULL;

    ELF_LOAD_RESULT KernelLoadResult;

    VOID *MemoryMap = NULL;

    UINTN MemoryMapSize;

    UINTN MapKey;

    UINTN DescriptorSize;

    UINT32 DescriptorVersion;

    UINTN Attempt;

    KERNEL_ENTRY KernelEntry;

    // ------------------------------------
    // Initialize Variables
    // ------------------------------------

    ZeroMem(
        &KernelLoadResult,
        sizeof(ELF_LOAD_RESULT)
    );

    // ------------------------------------
    // Startup
    // ------------------------------------

    Print(L"Welcome to Appendix OS.\n");
    Print(L"Built in 2026 12/29\n");
    Print(L"Appendix Bootloader started successfully.\n\n");

    // ------------------------------------
    // GOP Initialization
    // ------------------------------------

    Status = SystemTable->BootServices->LocateProtocol(
        &gEfiGraphicsOutputProtocolGuid,
        NULL,
        (VOID **)&Gop
    );

    if (EFI_ERROR(Status))
    {
        Print(L"GOP initialization failed: %r\n", Status);
        return Status;
    }

    if (Gop == NULL ||
        Gop->Mode == NULL ||
        Gop->Mode->Info == NULL)
    {
        return EFI_DEVICE_ERROR;
    }

    Print(L"Graphics initialization completed.\n");

    // ------------------------------------
    // Allocate BootInfo
    // ------------------------------------

    Status = SystemTable->BootServices->AllocatePool(
        EfiLoaderData,
        sizeof(BootInfo),
        (VOID **)&KernelBootInfo
    );

    if (EFI_ERROR(Status))
    {
        Print(L"BootInfo allocation failed: %r\n", Status);
        return Status;
    }

    ZeroMem(
        KernelBootInfo,
        sizeof(BootInfo)
    );

    // ------------------------------------
    // Populate BootInfo
    // ------------------------------------

    KernelBootInfo->framebuffer_address =
        Gop->Mode->FrameBufferBase;

    KernelBootInfo->framebuffer_size =
        Gop->Mode->FrameBufferSize;

    KernelBootInfo->screen_width =
        Gop->Mode->Info->HorizontalResolution;

    KernelBootInfo->screen_height =
        Gop->Mode->Info->VerticalResolution;

    KernelBootInfo->pixels_per_scanline =
        Gop->Mode->Info->PixelsPerScanLine;

    KernelBootInfo->pixel_format =
        Gop->Mode->Info->PixelFormat;

    Print(
        L"Resolution: %ux%u\n\n",
        KernelBootInfo->screen_width,
        KernelBootInfo->screen_height
    );

    // ------------------------------------
    // Load Kernel
    // ------------------------------------

    Print(L"========== KERNEL LOADER ==========\n");

    Status = LoadKernelFromDisk(
        ImageHandle,
        SystemTable,
        &KernelLoadResult
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Kernel loading failed: %r\n", Status);

        goto Failure;
    }

    // ------------------------------------
    // Display Kernel Information
    // ------------------------------------

    Print(L"\n========== KERNEL INFORMATION ==========\n");

    Print(
        L"Entry Point : 0x%lx\n",
        KernelLoadResult.EntryPoint
    );

    Print(
        L"Segments    : %lu\n",
        (UINT64)KernelLoadResult.SegmentCount
    );

    for (UINTN i = 0; i < KernelLoadResult.SegmentCount; i++)
    {
        Print(
            L"Segment #%lu\n",
            (UINT64)i
        );

        Print(
            L"  Base Address: 0x%lx\n",
            KernelLoadResult.Segments[i].BaseAddress
        );

        Print(
            L"  Pages       : %lu\n",
            (UINT64)KernelLoadResult.Segments[i].NumberOfPages
        );
    }

    Print(L"\nKernel loading completed successfully.\n");

    // ------------------------------------
    // Validate Kernel Entry
    // ------------------------------------

    if (KernelLoadResult.Loaded == FALSE ||
        KernelLoadResult.EntryPoint == 0)
    {
        Status = EFI_LOAD_ERROR;
        Print(L"Invalid kernel entry point.\n");
        goto Failure;
    }

    // ------------------------------------
    // Prepare Kernel Entry Function
    // ------------------------------------

    KernelEntry = (KERNEL_ENTRY)(UINTN)
        KernelLoadResult.EntryPoint;

    // ------------------------------------
    // Allocate Memory Map Buffer
    // ------------------------------------

    Print(L"\nPreparing memory map...\n");

    Status = SystemTable->BootServices->AllocatePool(
        EfiLoaderData,
        MEMORY_MAP_BUFFER_SIZE,
        &MemoryMap
    );

    if (EFI_ERROR(Status))
    {
        Print(L"Memory map buffer allocation failed: %r\n", Status);
        goto Failure;
    }

    // ------------------------------------
    // Display Final Information
    // ------------------------------------

    Print(L"\n========== FRAMEBUFFER INFO ==========\n");

    Print(
        L"Address    : 0x%lx\n",
        KernelBootInfo->framebuffer_address
    );

    Print(
        L"Size       : %lu bytes\n",
        KernelBootInfo->framebuffer_size
    );

    Print(
        L"Resolution : %ux%u\n",
        KernelBootInfo->screen_width,
        KernelBootInfo->screen_height
    );

    Print(
        L"Scanline   : %u\n",
        KernelBootInfo->pixels_per_scanline
    );

    Print(
        L"PixelFormat: %u\n\n",
        KernelBootInfo->pixel_format
    );

    Print(L"Exiting UEFI Boot Services...\n");

    // ====================================
    // Exit Boot Services
    // ====================================

    // IMPORTANT:
    // Do not call Print, AllocatePool, FreePool,
    // Stall or other Boot Services between
    // GetMemoryMap and ExitBootServices.

    for (Attempt = 0;
         Attempt < EXIT_BOOT_SERVICES_MAX_ATTEMPTS;
         Attempt++)
    {
        MemoryMapSize = MEMORY_MAP_BUFFER_SIZE;

        Status = SystemTable->BootServices->GetMemoryMap(
            &MemoryMapSize,
            MemoryMap,
            &MapKey,
            &DescriptorSize,
            &DescriptorVersion
        );

        if (EFI_ERROR(Status))
        {
            // Do not use Print here.
            // The handoff process must stop.
            CpuDeadLoop();
        }

        Status = SystemTable->BootServices->ExitBootServices(
            ImageHandle,
            MapKey
        );

        if (!EFI_ERROR(Status))
        {
            break;
        }

        if (Status != EFI_INVALID_PARAMETER)
        {
            CpuDeadLoop();
        }

        // EFI_INVALID_PARAMETER means the map key
        // became stale. Retry GetMemoryMap.
    }

    if (Attempt == EXIT_BOOT_SERVICES_MAX_ATTEMPTS)
    {
        CpuDeadLoop();
    }

    // ====================================
    // Boot Services Are Now Unavailable
    // ====================================

    // Do not use UEFI Boot Services from here.

    // Microsoft x64 ABI:
    // RCX = KernelBootInfo

    KernelEntry(KernelBootInfo);

    // Kernel entry should never return.

    CpuDeadLoop();

    return EFI_SUCCESS;

Failure:

    // ------------------------------------
    // Release Kernel Memory
    // ------------------------------------

    if (KernelLoadResult.SegmentCount > 0)
    {
        EFI_STATUS UnloadStatus;

        UnloadStatus = ElfUnloadKernel(
            SystemTable->BootServices,
            &KernelLoadResult
        );

        if (EFI_ERROR(UnloadStatus))
        {
            Print(
                L"Kernel memory cleanup failed: %r\n",
                UnloadStatus
            );
        }
    }

    // ------------------------------------
    // Release BootInfo
    // ------------------------------------

    if (KernelBootInfo != NULL)
    {
        SystemTable->BootServices->FreePool(
            KernelBootInfo
        );
    }

    // ------------------------------------
    // Release Memory Map Buffer
    // ------------------------------------

    if (MemoryMap != NULL)
    {
        SystemTable->BootServices->FreePool(
            MemoryMap
        );
    }

    return Status;
}
