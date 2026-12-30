#include <Uefi.h>

#include <Library/BaseMemoryLib.h>

#include "ElfLoader.h"

// ========================================
// Internal Helpers
// ========================================

#define ELF_PAGE_SIZE EFI_PAGE_SIZE

#define ELF_PAGE_MASK (ELF_PAGE_SIZE - 1)

// ----------------------------------------
// Check Addition Overflow
// ----------------------------------------

STATIC
BOOLEAN
ElfAddOverflow(
    UINT64 A,
    UINT64 B,
    UINT64 *Result
)
{
    if (A > MAX_UINT64 - B)
    {
        return TRUE;
    }

    *Result = A + B;

    return FALSE;
}

// ----------------------------------------
// Check Power Of Two
// ----------------------------------------

STATIC
BOOLEAN
ElfIsPowerOfTwo(
    UINT64 Value
)
{
    if (Value == 0)
    {
        return FALSE;
    }

    return (Value & (Value - 1)) == 0;
}

// ----------------------------------------
// Get Program Header
// ----------------------------------------

STATIC
EFI_STATUS
ElfGetProgramHeader(
    IN CONST UINT8 *FileBuffer,
    IN UINTN FileSize,
    IN CONST ELF64_EHDR *Header,
    IN UINTN Index,
    OUT ELF64_PHDR *ProgramHeader
)
{
    UINT64 Offset;

    if (Index >= Header->e_phnum)
    {
        return EFI_INVALID_PARAMETER;
    }

    if (Header->e_phentsize != sizeof(ELF64_PHDR))
    {
        return EFI_LOAD_ERROR;
    }

    Offset = Header->e_phoff +
             ((UINT64)Index * Header->e_phentsize);

    if (Offset > FileSize)
    {
        return EFI_LOAD_ERROR;
    }

    if (sizeof(ELF64_PHDR) > FileSize - (UINTN)Offset)
    {
        return EFI_LOAD_ERROR;
    }

    CopyMem(
        ProgramHeader,
        FileBuffer + (UINTN)Offset,
        sizeof(ELF64_PHDR)
    );

    return EFI_SUCCESS;
}

// ----------------------------------------
// Validate ELF Identification
// ----------------------------------------

STATIC
BOOLEAN
ElfValidateIdentification(
    IN CONST ELF64_EHDR *Header
)
{
    if (Header->e_ident[0] != ELF_MAGIC_0 ||
        Header->e_ident[1] != ELF_MAGIC_1 ||
        Header->e_ident[2] != ELF_MAGIC_2 ||
        Header->e_ident[3] != ELF_MAGIC_3)
    {
        return FALSE;
    }

    if (Header->e_ident[4] != ELFCLASS64)
    {
        return FALSE;
    }

    if (Header->e_ident[5] != ELFDATA2LSB)
    {
        return FALSE;
    }

    if (Header->e_ident[6] != EV_CURRENT)
    {
        return FALSE;
    }

    return TRUE;
}

// ----------------------------------------
// Validate ELF Header
// ----------------------------------------

STATIC
EFI_STATUS
ElfValidateHeader(
    IN CONST ELF64_EHDR *Header,
    IN UINTN FileSize
)
{
    UINT64 ProgramHeaderTableSize;

    if (!ElfValidateIdentification(Header))
    {
        return EFI_LOAD_ERROR;
    }

    if (Header->e_type != ET_EXEC)
    {
        return EFI_UNSUPPORTED;
    }

    if (Header->e_machine != EM_X86_64)
    {
        return EFI_UNSUPPORTED;
    }

    if (Header->e_version != EV_CURRENT)
    {
        return EFI_LOAD_ERROR;
    }

    if (Header->e_ehsize != sizeof(ELF64_EHDR))
    {
        return EFI_LOAD_ERROR;
    }

    if (Header->e_phentsize != sizeof(ELF64_PHDR))
    {
        return EFI_LOAD_ERROR;
    }

    if (Header->e_phnum == 0)
    {
        return EFI_LOAD_ERROR;
    }

    // Validate Program Header Table bounds.

    if (Header->e_phoff > FileSize)
    {
        return EFI_LOAD_ERROR;
    }

    ProgramHeaderTableSize =
        (UINT64)Header->e_phnum * Header->e_phentsize;

    if (ProgramHeaderTableSize >
        (UINT64)FileSize - Header->e_phoff)
    {
        return EFI_LOAD_ERROR;
    }

    return EFI_SUCCESS;
}

// ----------------------------------------
// Validate Load Segment
// ----------------------------------------

STATIC
EFI_STATUS
ElfValidateLoadSegment(
    IN CONST ELF64_PHDR *ProgramHeader,
    IN UINTN FileSize
)
{
    UINT64 EndAddress;

    if (ProgramHeader->p_memsz == 0)
    {
        return EFI_LOAD_ERROR;
    }

    if (ProgramHeader->p_filesz > ProgramHeader->p_memsz)
    {
        return EFI_LOAD_ERROR;
    }

    if (ProgramHeader->p_offset > FileSize)
    {
        return EFI_LOAD_ERROR;
    }

    if (ProgramHeader->p_filesz >
        (UINT64)FileSize - ProgramHeader->p_offset)
    {
        return EFI_LOAD_ERROR;
    }

    if (ProgramHeader->p_flags & ~(PF_R | PF_W | PF_X))
    {
        return EFI_LOAD_ERROR;
    }

    // This initial loader uses identity physical addresses.

    if (ProgramHeader->p_paddr != ProgramHeader->p_vaddr)
    {
        return EFI_UNSUPPORTED;
    }

    // Physical address must be page aligned.

    if ((ProgramHeader->p_paddr & ELF_PAGE_MASK) != 0)
    {
        return EFI_UNSUPPORTED;
    }

    // Validate address range.

    if (ElfAddOverflow(
            ProgramHeader->p_paddr,
            ProgramHeader->p_memsz,
            &EndAddress))
    {
        return EFI_LOAD_ERROR;
    }

    // Validate alignment.

    if (ProgramHeader->p_align > 1)
    {
        if (!ElfIsPowerOfTwo(ProgramHeader->p_align))
        {
            return EFI_LOAD_ERROR;
        }

        if ((ProgramHeader->p_vaddr % ProgramHeader->p_align) !=
            (ProgramHeader->p_offset % ProgramHeader->p_align))
        {
            return EFI_LOAD_ERROR;
        }
    }

    return EFI_SUCCESS;
}

// ----------------------------------------
// Calculate Allocated Page Range
// ----------------------------------------

STATIC
EFI_STATUS
ElfGetPageRange(
    IN CONST ELF64_PHDR *ProgramHeader,
    OUT UINT64 *PageStart,
    OUT UINT64 *PageEnd
)
{
    UINT64 EndAddress;

    if (ElfAddOverflow(
            ProgramHeader->p_paddr,
            ProgramHeader->p_memsz,
            &EndAddress))
    {
        return EFI_LOAD_ERROR;
    }

    if (ElfAddOverflow(
            EndAddress,
            ELF_PAGE_MASK,
            PageEnd))
    {
        return EFI_LOAD_ERROR;
    }

    *PageStart = ProgramHeader->p_paddr;

    *PageEnd &= ~((UINT64)ELF_PAGE_MASK);

    return EFI_SUCCESS;
}

// ----------------------------------------
// Check Segment Overlap
// ----------------------------------------

STATIC
EFI_STATUS
ElfCheckSegmentOverlap(
    IN CONST UINT8 *FileBuffer,
    IN UINTN FileSize,
    IN CONST ELF64_EHDR *Header
)
{
    UINTN i;
    UINTN j;

    ELF64_PHDR A;
    ELF64_PHDR B;

    UINT64 AStart;
    UINT64 AEnd;

    UINT64 BStart;
    UINT64 BEnd;

    EFI_STATUS Status;

    for (i = 0; i < Header->e_phnum; i++)
    {
        Status = ElfGetProgramHeader(
            FileBuffer,
            FileSize,
            Header,
            i,
            &A
        );

        if (EFI_ERROR(Status))
        {
            return Status;
        }

        if (A.p_type != PT_LOAD)
        {
            continue;
        }

        Status = ElfGetPageRange(
            &A,
            &AStart,
            &AEnd
        );

        if (EFI_ERROR(Status))
        {
            return Status;
        }

        for (j = i + 1; j < Header->e_phnum; j++)
        {
            Status = ElfGetProgramHeader(
                FileBuffer,
                FileSize,
                Header,
                j,
                &B
            );

            if (EFI_ERROR(Status))
            {
                return Status;
            }

            if (B.p_type != PT_LOAD)
            {
                continue;
            }

            Status = ElfGetPageRange(
                &B,
                &BStart,
                &BEnd
            );

            if (EFI_ERROR(Status))
            {
                return Status;
            }

            if (AStart < BEnd && BStart < AEnd)
            {
                return EFI_LOAD_ERROR;
            }
        }
    }

    return EFI_SUCCESS;
}

// ========================================
// Main ELF Loader
// ========================================

EFI_STATUS
ElfLoadKernel(
    IN EFI_BOOT_SERVICES *BootServices,
    IN CONST VOID *FileBuffer,
    IN UINTN FileSize,
    OUT ELF_LOAD_RESULT *Result
)
{
    CONST UINT8 *Buffer;

    CONST ELF64_EHDR *Header;

    ELF64_PHDR ProgramHeader;

    EFI_STATUS Status;

    UINTN i;

    UINTN LoadSegmentCount = 0;

    UINT64 EntryPoint;

    BOOLEAN EntryPointExecutable = FALSE;

    UINT64 PageCount64;

    UINTN PageCount;

    EFI_PHYSICAL_ADDRESS LoadAddress;

    VOID *Destination;

    if (BootServices == NULL ||
        FileBuffer == NULL ||
        Result == NULL)
    {
        return EFI_INVALID_PARAMETER;
    }

    SetMem(Result, sizeof(ELF_LOAD_RESULT), 0);

    if (FileSize < sizeof(ELF64_EHDR))
    {
        return EFI_LOAD_ERROR;
    }

    Buffer = (CONST UINT8 *)FileBuffer;

    Header = (CONST ELF64_EHDR *)FileBuffer;

    // ------------------------------------
    // Validate ELF Header
    // ------------------------------------

    Status = ElfValidateHeader(
        Header,
        FileSize
    );

    if (EFI_ERROR(Status))
    {
        return Status;
    }

    EntryPoint = Header->e_entry;

    // ------------------------------------
    // Validate All Load Segments
    // ------------------------------------

    for (i = 0; i < Header->e_phnum; i++)
    {
        Status = ElfGetProgramHeader(
            Buffer,
            FileSize,
            Header,
            i,
            &ProgramHeader
        );

        if (EFI_ERROR(Status))
        {
            return Status;
        }

        if (ProgramHeader.p_type != PT_LOAD)
        {
            continue;
        }

        Status = ElfValidateLoadSegment(
            &ProgramHeader,
            FileSize
        );

        if (EFI_ERROR(Status))
        {
            return Status;
        }

        LoadSegmentCount++;

        if (LoadSegmentCount > ELF_MAX_LOAD_SEGMENTS)
        {
            return EFI_OUT_OF_RESOURCES;
        }

        // Check whether entry point is in an executable segment.

        if ((ProgramHeader.p_flags & PF_X) != 0)
        {
            UINT64 SegmentEnd;

            if (ElfAddOverflow(
                    ProgramHeader.p_vaddr,
                    ProgramHeader.p_memsz,
                    &SegmentEnd))
            {
                return EFI_LOAD_ERROR;
            }

            if (EntryPoint >= ProgramHeader.p_vaddr &&
                EntryPoint < SegmentEnd)
            {
                EntryPointExecutable = TRUE;
            }
        }
    }

    if (LoadSegmentCount == 0)
    {
        return EFI_LOAD_ERROR;
    }

    if (!EntryPointExecutable)
    {
        return EFI_LOAD_ERROR;
    }

    // ------------------------------------
    // Check Segment Overlap
    // ------------------------------------

    Status = ElfCheckSegmentOverlap(
        Buffer,
        FileSize,
        Header
    );

    if (EFI_ERROR(Status))
    {
        return Status;
    }

    // ------------------------------------
    // Load Segments
    // ------------------------------------

    for (i = 0; i < Header->e_phnum; i++)
    {
        Status = ElfGetProgramHeader(
            Buffer,
            FileSize,
            Header,
            i,
            &ProgramHeader
        );

        if (EFI_ERROR(Status))
        {
            goto LoadFailure;
        }

        if (ProgramHeader.p_type != PT_LOAD)
        {
            continue;
        }

        // Calculate required pages safely.

        PageCount64 =
            ProgramHeader.p_memsz / EFI_PAGE_SIZE;

        if ((ProgramHeader.p_memsz % EFI_PAGE_SIZE) != 0)
        {
            PageCount64++;
        }

        if (PageCount64 == 0 ||
            PageCount64 > MAX_UINTN / EFI_PAGE_SIZE)
        {
            Status = EFI_OUT_OF_RESOURCES;
        goto LoadFailure;
        }

        PageCount = (UINTN)PageCount64;

        LoadAddress = ProgramHeader.p_paddr;

        // Allocate memory at the exact physical address.

        Status = BootServices->AllocatePages(
            AllocateAddress,
            EfiLoaderData,
            PageCount,
            &LoadAddress
        );

        if (EFI_ERROR(Status))
        {
            goto LoadFailure;
        }

        // Record allocation immediately for rollback.

        Result->Segments[Result->SegmentCount].BaseAddress =
            LoadAddress;

        Result->Segments[Result->SegmentCount].NumberOfPages =
            PageCount;

        Result->SegmentCount++;

        Destination = (VOID *)(UINTN)LoadAddress;

        // Clear the complete allocated memory region.
        // This also initializes BSS to zero.

        SetMem(
            Destination,
            PageCount * EFI_PAGE_SIZE,
            0
        );

        // Copy file-backed segment data.

        if (ProgramHeader.p_filesz > 0)
        {
            CopyMem(
                Destination,
                Buffer + (UINTN)ProgramHeader.p_offset,
                (UINTN)ProgramHeader.p_filesz
            );
        }
    }

    // ------------------------------------
    // Finish
    // ------------------------------------

    Result->EntryPoint = EntryPoint;

    Result->Loaded = TRUE;

    return EFI_SUCCESS;

// ========================================
// Load Failure
// ========================================

LoadFailure:

    ElfUnloadKernel(
        BootServices,
        Result
    );

    return Status;
}

// ========================================
// Unload Kernel
// ========================================

EFI_STATUS
ElfUnloadKernel(
    IN EFI_BOOT_SERVICES *BootServices,
    IN OUT ELF_LOAD_RESULT *Result
)
{
    EFI_STATUS FinalStatus = EFI_SUCCESS;

    EFI_STATUS Status;

    UINTN i;

    if (BootServices == NULL || Result == NULL)
    {
        return EFI_INVALID_PARAMETER;
    }

    for (i = Result->SegmentCount; i > 0; i--)
    {
        Status = BootServices->FreePages(
            Result->Segments[i - 1].BaseAddress,
            Result->Segments[i - 1].NumberOfPages
        );

        if (EFI_ERROR(Status))
        {
            FinalStatus = Status;
        }
    }

    if (!EFI_ERROR(FinalStatus))
    {
        SetMem(
            Result,
            sizeof(ELF_LOAD_RESULT),
            0
        );
    }

    return FinalStatus;
}
