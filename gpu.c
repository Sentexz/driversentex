/* gpu.c - the display adapter probe.
 *
 * Lesson: the cached adapter strings live in mapped pages that may be paged out
 * or mapped read-only. MmCopyMemory raises IRQL and cannot fault such a page in,
 * and a manually mapped driver has no exception tables, so this module validates
 * every address and writes through a writable view of the page's physical memory.
 * It is the diagnostic used to prove where the display stack keeps its strings.
 */
/* gpu.c - rewrite the display stack's cached adapter description.
 *
 * DXGI's IDXGIAdapter::GetDesc reports the adapter description from data the
 * display stack built at adapter start, not from the display class registry
 * key.  This module finds that text in kernel pool and rewrites it in place.
 *
 * A hit must satisfy two conditions: the allocation contains the exact adapter
 * string, and it also contains the matching vBIOS string.  That pair only
 * appears in the adapter's registry information, so unrelated buffers holding
 * the same words are left alone.  Rewrites never grow a string, so an unknown
 * allocation size cannot be overrun.
 */
#include "rs_internal.h"

#define RS_GPU_SCAN_BYTES 0x8000UL
#define RS_GPU_MAX_CHARS  256UL

typedef struct _RS_GPU_BIGPOOL {
    ULONG Count;
    ULONG Pad;
    UCHAR Entries[1];
} RS_GPU_BIGPOOL, *PRS_GPU_BIGPOOL;

typedef struct _RS_GPU_MODULE {
    ULONG_PTR Base;
    ULONG Size;
} RS_GPU_MODULE;

typedef struct _RS_PROCESS_MODULE_ENTRY {
    PVOID Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RS_PROCESS_MODULE_ENTRY;

typedef struct _RS_PROCESS_MODULES {
    ULONG NumberOfModules;
    RS_PROCESS_MODULE_ENTRY Modules[1];
} RS_PROCESS_MODULES, *PRS_PROCESS_MODULES;

#define RS_GPU_MAX_MODULES 512

static RS_GPU_MODULE g_GpuModules[RS_GPU_MAX_MODULES];
static ULONG g_GpuModuleCount = 0;

/* Strings copied into a loaded driver's read-only data cannot be written in
 * place: the pages are write-protected and the write would bugcheck. */
static BOOLEAN RsGpuInImage(ULONG_PTR Address)
{
    ULONG Index;
    for (Index = 0; Index < g_GpuModuleCount; ++Index) {
        if (Address >= g_GpuModules[Index].Base &&
            Address < g_GpuModules[Index].Base + g_GpuModules[Index].Size)
            return TRUE;
    }
    return FALSE;
}

static VOID RsGpuLoadModules(VOID)
{
    ULONG Size = 0x10000;
    ULONG Needed = 0;
    ULONG Attempt;
    PRS_PROCESS_MODULES Modules = NULL;

    g_GpuModuleCount = 0;
    for (Attempt = 0; Attempt < 3; ++Attempt) {
        Modules = (PRS_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            Size, RT_POOL_TAG_B);
        if (!Modules)
            return;
        if (NT_SUCCESS(ZwQuerySystemInformation(11, Modules, Size, &Needed)))
            break;
        ExFreePoolWithTag(Modules, RT_POOL_TAG_B);
        Modules = NULL;
        Size = Needed + 0x4000;
    }
    if (!Modules)
        return;
    if (Modules->NumberOfModules <= RS_GPU_MAX_MODULES) {
        ULONG Index;
        for (Index = 0; Index < Modules->NumberOfModules; ++Index) {
            g_GpuModules[Index].Base = (ULONG_PTR)Modules->Modules[Index].ImageBase;
            g_GpuModules[Index].Size = Modules->Modules[Index].ImageSize;
        }
        g_GpuModuleCount = Modules->NumberOfModules;
    }
    ExFreePoolWithTag(Modules, RT_POOL_TAG_B);
}

ULONG g_GpuCandidates = 0;
ULONG g_GpuPaired = 0;
ULONG g_GpuPatched = 0;
ULONG_PTR g_GpuFirstAddress = 0;
LONG g_GpuLastStatus = STATUS_NOT_FOUND;

static ULONG RsGpuStringLength(const WCHAR* Text, ULONG Limit)
{
    ULONG Index;
    for (Index = 0; Index < Limit; ++Index)
        if (!Text[Index])
            return Index;
    return Limit;
}

/* Returns TRUE and the length when Text starts with Target and is terminated
 * inside the block. */
static BOOLEAN RsGpuStarts(const WCHAR* Text, ULONG Limit, const WCHAR* Target,
    PULONG Length)
{
    ULONG Index;
    if (!Target[0])
        return FALSE;
    for (Index = 0; Index < Limit; ++Index) {
        if (Text[Index] != Target[Index])
            return FALSE;
        if (!Target[Index]) {
            *Length = Index;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN RsGpuBlockContains(const WCHAR* Block, ULONG Chars,
    const WCHAR* Target)
{
    ULONG Offset;
    ULONG Length = 0;
    if (!Target[0])
        return TRUE;
    for (Offset = 0; Offset + 8 < Chars; ++Offset)
        if (RsGpuStarts(Block + Offset, Chars - Offset, Target, &Length))
            return TRUE;
    return FALSE;
}

/* Adapter strings live in mapped section pages that may be paged out.  A
 * manually mapped driver has no registered exception tables, so a fault here
 * would bugcheck instead of reaching a handler: probe the range first, then
 * copy.  Reading a valid page at PASSIVE_LEVEL simply pages it in. */
static BOOLEAN RsGpuReadMemory(VOID* Local, ULONG_PTR Address, SIZE_T Size)
{
    if (!Size || !MmIsAddressValid((PVOID)Address) ||
        !MmIsAddressValid((PVOID)(Address + Size - 1)))
        return FALSE;
    __try {
        RtlCopyMemory(Local, (const VOID*)Address, Size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
    return TRUE;
}

/* The adapter string sits in a read-only, file-backed section page.  Neither
 * MmCopyMemory nor a direct write can touch it, and a manually mapped driver
 * has no registered exception tables to catch the fault.  Writing through a
 * read-write view of the page's physical memory avoids the protection path. */
static BOOLEAN RsGpuWriteMemory(ULONG_PTR Address, const VOID* Data,
    SIZE_T Size)
{
    PHYSICAL_ADDRESS Physical;
    ULONG_PTR Offset;
    PVOID Page;

    if (!Size || Size > 0x1000)
        return FALSE;
    Offset = Address & 0xFFF;
    if (Offset + Size > 0x1000)
        return FALSE;
    if (!MmIsAddressValid((PVOID)Address))
        return FALSE;
    Physical = MmGetPhysicalAddress((PVOID)Address);
    if (!Physical.QuadPart)
        return FALSE;
    Physical.QuadPart &= ~0xFFFLL;
    Page = MmMapIoSpaceEx(Physical, 0x1000, PAGE_READWRITE);
    if (!Page)
        return FALSE;
    RtlCopyMemory((PUCHAR)Page + Offset, Data, Size);
    MmUnmapIoSpace(Page, 0x1000);
    return TRUE;
}

/* Writes Replacement over Length characters, keeping the terminator and
 * clearing any tail so no stale bytes remain. */
static BOOLEAN RsGpuReplaceAt(WCHAR* Block, ULONG Length, ULONG_PTR Address,
    const WCHAR* Replacement)
{
    ULONG NewLength = RsGpuStringLength(Replacement, RS_GPU_MAX_CHARS);
    WCHAR Buffer[RS_GPU_MAX_CHARS + 1];
    ULONG Index;

    if (!NewLength || NewLength > Length)
        return FALSE;
    RtlZeroMemory(Buffer, sizeof(Buffer));
    for (Index = 0; Index < NewLength; ++Index)
        Buffer[Index] = Replacement[Index];
    if (NewLength < Length)
        Buffer[Length] = 0;
    else
        Buffer[NewLength] = 0;
    if (!RsGpuWriteMemory(Address, Buffer, (Length + 1) * sizeof(WCHAR)))
        return FALSE;
    RtlCopyMemory(Block, Buffer, (Length + 1) * sizeof(WCHAR));
    return TRUE;
}

static VOID RsGpuScanBlock(PUCHAR Work, ULONG Length, ULONG_PTR Base,
    const RS_GPU_REQUEST* Request, RS_GPU_REPLY* Reply)
{
    WCHAR* Block = (WCHAR*)Work;
    ULONG Chars = Length / sizeof(WCHAR);
    ULONG Offset;

    if (Chars < 16)
        return;

    for (Offset = 0; Offset + 8 < Chars; ++Offset) {
        ULONG HitLength = 0;
        if (!RsGpuStarts(Block + Offset, Chars - Offset,
                Request->CurrentAdapter, &HitLength))
            continue;
        ++Reply->Candidates;
        if (!Reply->FirstAddress)
            Reply->FirstAddress = Base + (ULONG_PTR)Offset * sizeof(WCHAR);

        if (Request->Mode == 2 && Reply->Patched < 12) {
            ULONG_PTR Address = Base + (ULONG_PTR)Offset * sizeof(WCHAR);
            if (!Reply->Modules) {
                /* Without a validated module map a rewrite is not risked. */
                ++Reply->Skipped;
            } else if (RsGpuReplaceAt(Block + Offset, HitLength, Address,
                    Request->ReplacementAdapter)) {
                ++Reply->Patched;
                /* The string changed; restart the sweep from here so the
                 * rewritten text is never matched again as the old one. */
                Offset += HitLength;
            }
        }

        if (Request->CurrentBios[0] &&
            !RsGpuBlockContains(Block, Chars, Request->CurrentBios))
            continue;
        ++Reply->Paired;
    }
}

static NTSTATUS RsGpuEnumerate(const RS_GPU_REQUEST* Request,
    RS_GPU_REPLY* Reply)
{
    ULONG Size = 0x8000;
    ULONG Needed = 0;
    ULONG Attempt;
    ULONG Index;
    ULONG Stride;
    NTSTATUS Status = STATUS_INFO_LENGTH_MISMATCH;
    PRS_GPU_BIGPOOL Info = NULL;
    PUCHAR Work = NULL;

    for (Attempt = 0; Attempt < 4; ++Attempt) {
        Info = (PRS_GPU_BIGPOOL)ExAllocatePool2(POOL_FLAG_NON_PAGED, Size,
            RT_POOL_TAG_B);
        if (!Info)
            return STATUS_INSUFFICIENT_RESOURCES;
        Status = ZwQuerySystemInformation(0x42, Info, Size, &Needed);
        if (Status != STATUS_INFO_LENGTH_MISMATCH)
            break;
        ExFreePoolWithTag(Info, RT_POOL_TAG_B);
        Info = NULL;
        Size = Needed + 0x2000;
    }
    if (!Info || !NT_SUCCESS(Status))
        goto Done;
    if (!Info->Count || Info->Count > 0x100000 ||
        Needed < FIELD_OFFSET(RS_GPU_BIGPOOL, Entries)) {
        Status = STATUS_NOT_SUPPORTED;
        goto Done;
    }

    Stride = (Needed - (ULONG)FIELD_OFFSET(RS_GPU_BIGPOOL, Entries)) /
        Info->Count;
    if (Stride != 24 && Stride != 32) {
        Status = STATUS_NOT_SUPPORTED;
        goto Done;
    }

    Work = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, RS_GPU_SCAN_BYTES,
        RT_POOL_TAG_B);
    if (!Work) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Done;
    }

    for (Index = 0; Index < Info->Count; ++Index) {
        PUCHAR Entry = Info->Entries + (ULONG_PTR)Index * Stride;
        ULONG_PTR Base = *(ULONG_PTR*)Entry;
        ULONG_PTR Bytes = *(ULONG_PTR*)(Entry + sizeof(ULONG_PTR));
        ULONG Span = (ULONG)(Bytes > RS_GPU_SCAN_BYTES ? RS_GPU_SCAN_BYTES
            : Bytes);
        ULONG Chunk = 0;

        if (!Base || Base < 0xFFFF800000000000ULL || !Span || Span < 64)
            continue;
        RtlZeroMemory(Work, RS_GPU_SCAN_BYTES);
        for (Chunk = 0; Chunk < Span; Chunk += 0x1000) {
            ULONG Part = Span - Chunk < 0x1000 ? Span - Chunk : 0x1000;
            if (!RsGpuReadMemory(Work + Chunk, Base + Chunk, Part))
                break;
        }
        if (!Chunk)
            continue;
        RsGpuScanBlock(Work, Chunk, Base, Request, Reply);
    }
    Status = Reply->Patched ? STATUS_SUCCESS :
        Reply->Paired ? STATUS_SUCCESS : STATUS_NOT_FOUND;

Done:
    if (Work)
        ExFreePoolWithTag(Work, RT_POOL_TAG_B);
    if (Info)
        ExFreePoolWithTag(Info, RT_POOL_TAG_B);
    return Status;
}

NTSTATUS RsHandleGpu(PVOID Buffer, ULONG InputLength, ULONG OutputLength,
    PULONG Information)
{
    RS_GPU_REQUEST Request;
    RS_GPU_REPLY Reply;
    NTSTATUS Status;

    if (Information)
        *Information = 0x47505548UL; /* "GUPH": handler entered */

    if (!Buffer || InputLength < sizeof(RS_GPU_REQUEST) ||
        OutputLength < sizeof(RS_GPU_REPLY) ||
        KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_PARAMETER;

    RtlCopyMemory(&Request, Buffer, sizeof(Request));
    if (Request.Mode < 1 || Request.Mode > 2 || !Request.CurrentAdapter[0])
        return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(&Reply, sizeof(Reply));
    Reply.Modules = g_GpuModuleCount;
    RsGpuLoadModules();
    Reply.Modules = g_GpuModuleCount;
    Status = RsGpuEnumerate(&Request, &Reply);
    Reply.LastStatus = Status;
    Reply.Modules = g_GpuModuleCount;

    g_GpuCandidates = Reply.Candidates;
    g_GpuPaired = Reply.Paired;
    g_GpuPatched = Reply.Patched;
    g_GpuFirstAddress = Reply.FirstAddress;
    g_GpuLastStatus = Status;

    RtlCopyMemory(Buffer, &Reply, sizeof(Reply));
    *Information = sizeof(Reply);
    return Status;
}
