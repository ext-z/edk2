#pragma once

#include <Uefi.h>

// ========================================
// ELF Basic Types
// ========================================

typedef UINT16 ELF64_HALF;
typedef UINT32 ELF64_WORD;
typedef UINT64 ELF64_XWORD;
typedef UINT64 ELF64_ADDR;
typedef UINT64 ELF64_OFF;

// ========================================
// ELF Identification
// ========================================

#define ELF_MAGIC_0       0x7F
#define ELF_MAGIC_1       'E'
#define ELF_MAGIC_2       'L'
#define ELF_MAGIC_3       'F'

#define ELFCLASS64        2
#define ELFDATA2LSB       1
#define EV_CURRENT        1

// ========================================
// ELF File Types
// ========================================

#define ET_NONE           0
#define ET_REL            1
#define ET_EXEC           2
#define ET_DYN            3

// ========================================
// ELF Machine Types
// ========================================

#define EM_X86_64         0x003E

// ========================================
// ELF Program Header Types
// ========================================

#define PT_NULL           0
#define PT_LOAD           1
#define PT_DYNAMIC        2
#define PT_INTERP         3
#define PT_NOTE           4
#define PT_SHLIB          5
#define PT_PHDR           6
#define PT_TLS            7

// ========================================
// ELF Program Header Flags
// ========================================

#define PF_X              0x1
#define PF_W              0x2
#define PF_R              0x4

// ========================================
// ELF64 Header
// ========================================

typedef struct
{
    UINT8 e_ident[16];

    ELF64_HALF e_type;
    ELF64_HALF e_machine;
    ELF64_WORD e_version;

    ELF64_ADDR e_entry;
    ELF64_OFF e_phoff;
    ELF64_OFF e_shoff;

    ELF64_WORD e_flags;

    ELF64_HALF e_ehsize;
    ELF64_HALF e_phentsize;
    ELF64_HALF e_phnum;
    ELF64_HALF e_shentsize;
    ELF64_HALF e_shnum;
    ELF64_HALF e_shstrndx;

} ELF64_EHDR;

// ========================================
// ELF64 Program Header
// ========================================

typedef struct
{
    ELF64_WORD p_type;
    ELF64_WORD p_flags;

    ELF64_OFF p_offset;
    ELF64_ADDR p_vaddr;
    ELF64_ADDR p_paddr;

    ELF64_XWORD p_filesz;
    ELF64_XWORD p_memsz;
    ELF64_XWORD p_align;

} ELF64_PHDR;

// ========================================
// Compile-time Validation
// ========================================

STATIC_ASSERT(sizeof(ELF64_HALF) == 2, "ELF64_HALF size error");
STATIC_ASSERT(sizeof(ELF64_WORD) == 4, "ELF64_WORD size error");
STATIC_ASSERT(sizeof(ELF64_XWORD) == 8, "ELF64_XWORD size error");
STATIC_ASSERT(sizeof(ELF64_ADDR) == 8, "ELF64_ADDR size error");
STATIC_ASSERT(sizeof(ELF64_OFF) == 8, "ELF64_OFF size error");

STATIC_ASSERT(sizeof(ELF64_EHDR) == 64, "ELF64_EHDR size error");
STATIC_ASSERT(sizeof(ELF64_PHDR) == 56, "ELF64_PHDR size error");
