/* smbios.c - patching the firmware table.
 *
 * Lesson: the SMBIOS table is not in one place. The firmware leaves it in
 * physical memory, Windows keeps a cached copy for WMI and the RSMB provider,
 * and parts of it can be found in the kernel image and in the big pool. A
 * spoof that patches one copy and leaves the others creates a contradiction
 * that a checker can read.
 *
 * Every scanner here validates a candidate table first (structure walk, length,
 * end marker) and re-reads after writing, so a false positive never corrupts
 * memory.
 */
/* smbios.c - bounded mssmbios cache discovery and structure-aware patching.
 * No physical-memory sweep and no arbitrary serial-string replacement. */
#include "rs_internal.h"
#include "../shared/smbios_format.h"

#define RS_MAX_CANDIDATES 4096UL

typedef struct _RS_SYS_MODULE {
    ULONG_PTR Reserved[2];
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullName[256];
} RS_SYS_MODULE, *PRS_SYS_MODULE;

typedef struct _RS_SYS_MODULES {
    ULONG Count;
    ULONG Pad;
    RS_SYS_MODULE Module[1];
} RS_SYS_MODULES, *PRS_SYS_MODULES;

static ULONG RsTextLength(const char* Text, ULONG Capacity)
{
    ULONG Length = 0;
    while (Length < Capacity && Text[Length])
        ++Length;
    return Length;
}

static int RsPrintable(const char* Text, ULONG Length)
{
    ULONG Index;
    for (Index = 0; Index < Length; ++Index) {
        if (Text[Index] < 0x20 || Text[Index] > 0x7E)
            return 0;
    }
    return 1;
}

static int RsValidatePair(const RS_SMBIOS_PAIR* Pair)
{
    ULONG Current = RsTextLength(Pair->Current, RS_SERIAL_CAP);
    ULONG Replacement = RsTextLength(Pair->Replacement, RS_SERIAL_CAP);

    if (!Current && !Replacement)
        return 1;
    if (!Current || Current != Replacement || Current >= RS_SERIAL_CAP)
        return 0;
    return RsPrintable(Pair->Current, Current) &&
        RsPrintable(Pair->Replacement, Replacement);
}

static NTSTATUS RsWriteChanges(ULONG_PTR Address, const UCHAR* Before,
    const UCHAR* After, ULONG Start, ULONG End)
{
    ULONG Offset = Start;

    while (Offset < End) {
        ULONG RunEnd;
        NTSTATUS Status;
        if (Before[Offset] == After[Offset]) {
            ++Offset;
            continue;
        }
        RunEnd = Offset + 1;
        while (RunEnd < End && Before[RunEnd] != After[RunEnd])
            ++RunEnd;
        Status = RsCopyKernel((PVOID)(After + Offset), Address + Offset,
            RunEnd - Offset, 1);
        if (!NT_SUCCESS(Status))
            return Status;
        Offset = RunEnd;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS RsPatchPairs(PRS_SMB_SCAN Scan, ULONG TableOffset,
    ULONG TableSize, const RS_SMBIOS_REQUEST* Request,
    ULONG* FoundMask, ULONG* AppliedMask)
{
    static const ULONG Bits[3] = { 1, 2, 4 };
    static const int Types[3] = { 1, 2, 3 };
    const RS_SMBIOS_PAIR* Pairs[3];
    ULONG Index;
    ULONG Applied = 0;

    Pairs[0] = &Request->System;
    Pairs[1] = &Request->Board;
    Pairs[2] = &Request->Chassis;

    static const UCHAR Types2[RS_BIOS_FIELD_COUNT] = {
        0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3,
        4, 4, 4, 4, 4, 4,
        17, 17, 17, 17, 17, 17,
        17, 17, 17, 17, 17, 17,
        17, 17, 17, 17, 17, 17
    };
    static const UCHAR Offsets[RS_BIOS_FIELD_COUNT] = {
        4, 5, 4, 5, 6, 0x19, 0x1A, 4, 5, 6, 8, 4, 6, 8,
        0x04, 0x07, 0x10, 0x20, 0x21, 0x22,
        0x10, 0x11, 0x17, 0x18, 0x19, 0x1A,
        0x10, 0x11, 0x17, 0x18, 0x19, 0x1A,
        0x10, 0x11, 0x17, 0x18, 0x19, 0x1A
    };
    static const UCHAR Instances[RS_BIOS_FIELD_COUNT] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 1, 1,
        2, 2, 2, 2, 2, 2
    };

    for (Index = 0; Index < 3; ++Index) {
        char Current[RS_SERIAL_CAP];
        if (!Pairs[Index]->Current[0])
            continue;
        if (rs_smbios_get_serial(Scan->Work + TableOffset, TableSize,
                Types[Index], Current, sizeof(Current)) == 1)
            *FoundMask |= Bits[Index];
        if (rs_smbios_patch_serial(Scan->Work + TableOffset, TableSize,
                Types[Index], Pairs[Index]->Current,
                Pairs[Index]->Replacement) == 1) {
            *AppliedMask |= Bits[Index];
            ++Applied;
        }
    }

    for (Index = 0; Index < RS_BIOS_FIELD_COUNT; ++Index) {
        const RS_SMBIOS_PAIR* Pair = &Request->Identity[Index];
        ULONG Bit = 1UL << (Index + 3);
        char Current[RS_SERIAL_CAP];
        if (!Pair->Current[0] || !Pair->Replacement[0])
            continue;
        if (rs_smbios_get_field_instance(Scan->Work + TableOffset, TableSize,
                Types2[Index], Offsets[Index], Instances[Index], Current,
                sizeof(Current)) == 1 && (Index + 3) < 31)
            *FoundMask |= Bit;
        if (rs_smbios_patch_field_instance(Scan->Work + TableOffset, TableSize,
                Types2[Index], Offsets[Index], Instances[Index],
                Pair->Current, Pair->Replacement) == 1) {
            if ((Index + 3) < 31)
                *AppliedMask |= Bit;
            ++Applied;
        }
    }

    if (Request->SystemUuidCurrent[0] || Request->SystemUuidCurrent[1] ||
        Request->SystemUuidCurrent[2] || Request->SystemUuidCurrent[3]) {
        UCHAR Current[16];
        if (rs_smbios_get_uuid(Scan->Work + TableOffset, TableSize,
                Current) == 1) {
            *FoundMask |= (1UL << 31);
            if (RtlCompareMemory(Current, Request->SystemUuidCurrent, 16) == 16 &&
                rs_smbios_patch_uuid(Scan->Work + TableOffset, TableSize,
                    Request->SystemUuidCurrent,
                    Request->SystemUuidReplacement) == 1) {
                *AppliedMask |= (1UL << 31);
                ++Applied;
            }
        }
    }
    return Applied ? STATUS_SUCCESS : STATUS_NO_MATCH;
}

/* Return 1 when a valid table was reached, 0 for an unrelated pointer.
 * A valid table with no matching current serial still counts as reached, but
 * produces no writes. */
int RsTryCandidate(ULONG_PTR Address, const RS_SMBIOS_REQUEST* Request,
    PRS_SMB_SCAN Scan, ULONG* FoundMask, ULONG* AppliedMask,
    NTSTATUS* WriteStatus)
{
    SIZE_T Got = 0;
    SIZE_T Wanted;
    ULONG TableOffset = 0;
    ULONG TableSize = 0;
    ULONG Total = 0;
    ULONG CandidateAppliedMask = 0;
    int Entry = 0;
    int Raw = 0;
    int FirmwareHeader = 0;
    NTSTATUS Status;

    *WriteStatus = STATUS_SUCCESS;
    if (Address < 0xFFFF800000000000ULL || ++Scan->Candidates > RS_MAX_CANDIDATES)
        return 0;

    Wanted = 0x1000;
    Status = RsReadKernelSome(Scan->Work, Address, Wanted, &Got);
    if (!NT_SUCCESS(Status) && !Got)
        return 0;

    {
        size_t Offset = 0;
        size_t Size = 0;
        size_t Used = 0;
        int Result = rs_smbios_entry_validate(Scan->Work, Got, &Offset, &Size);
        if (Result == RS_SMBIOS_VALID) {
            Entry = 1;
            TableOffset = (ULONG)Offset;
            TableSize = (ULONG)Size;
            Total = TableOffset + TableSize;
        } else {
            Result = rs_smbios_table_validate(Scan->Work, Got, &Used);
            if (Result != RS_SMBIOS_INVALID) {
                Raw = 1;
                if (Result == RS_SMBIOS_VALID) {
                    TableSize = (ULONG)Used;
                    Total = TableSize;
                }
            } else if (Got >= 8 && (Scan->Work[1] == 2 || Scan->Work[1] == 3)) {
                ULONG Length = *(ULONG*)(Scan->Work + 4);
                if (Length >= 16 && Length <= RS_SMBIOS_MAX) {
                    FirmwareHeader = 1;
                    TableOffset = 8;
                    TableSize = Length;
                    Total = 8 + Length;
                }
            }
        }
    }

    if (!Entry && !Raw && !FirmwareHeader)
        return 0;
    if (Total > RS_BUFFER_SIZE)
        return 0;

    while (Got < RS_BUFFER_SIZE) {
        size_t Used = 0;
        int Result;

        if (Total) {
            if (Got >= Total)
                break;
        } else {
            Result = rs_smbios_table_validate(Scan->Work, Got, &Used);
            if (Result == RS_SMBIOS_VALID) {
                TableSize = (ULONG)Used;
                Total = TableSize;
                break;
            }
            if (Result == RS_SMBIOS_INVALID)
                return 0;
        }

        Wanted = 0x1000;
        if (Total && Total - Got < Wanted)
            Wanted = Total - Got;
        if (RS_BUFFER_SIZE - Got < Wanted)
            Wanted = RS_BUFFER_SIZE - Got;
        {
            SIZE_T Added = 0;
            Status = RsReadKernelSome(Scan->Work + Got, Address + Got,
                Wanted, &Added);
            Got += Added;
            if (!Added)
                break;
            if (!NT_SUCCESS(Status) && !Total)
                break;
        }
    }

    if (Entry || FirmwareHeader) {
        size_t Used = 0;
        if (Got < Total || rs_smbios_table_validate(Scan->Work + TableOffset,
                TableSize, &Used) != RS_SMBIOS_VALID || Used > TableSize)
            return 0;
    } else {
        size_t Used = 0;
        if (rs_smbios_table_validate(Scan->Work, Got, &Used) != RS_SMBIOS_VALID)
            return 0;
        TableSize = (ULONG)Used;
        Total = TableSize;
    }

    if (!TableSize || Total > Got)
        return 0;

    ++Scan->ValidTables;
    RtlCopyMemory(Scan->Original, Scan->Work, Total);
    Status = RsPatchPairs(Scan, TableOffset, TableSize, Request,
        FoundMask, &CandidateAppliedMask);
    if (Status != STATUS_SUCCESS)
        return 1;

    if (Entry)
        rs_smbios_entry_fix_checksums(Scan->Work, TableOffset);

    /* Strings first, entry-point checksums last. */
    Status = RsWriteChanges(Address, Scan->Original, Scan->Work,
        TableOffset, Total);
    if (NT_SUCCESS(Status) && Entry)
        Status = RsWriteChanges(Address, Scan->Original, Scan->Work,
            0, TableOffset);
    if (!NT_SUCCESS(Status)) {
        *WriteStatus = Status;
        return 1;
    }

    /* A successful copy status is not enough: prove the bytes landed. */
    RtlZeroMemory(Scan->Original, Total);
    Status = RsCopyKernel(Scan->Original, Address, Total, 0);
    if (!NT_SUCCESS(Status) ||
        RtlCompareMemory(Scan->Original, Scan->Work, Total) != Total) {
        *WriteStatus = STATUS_UNSUCCESSFUL;
        return 1;
    }

    *AppliedMask |= CandidateAppliedMask;
    ++g_SmbiosTables;
    return 1;
}

static VOID RsCopyDeviceMemory(volatile VOID* Destination,
    volatile const VOID* Source, SIZE_T Length);
static NTSTATUS RsWriteDeviceChanges(PUCHAR Mapped, const UCHAR* Before,
    const UCHAR* After, ULONG Start, ULONG End);

static int RsTryMappedTable(PUCHAR Mapped, ULONG Size,
    const RS_SMBIOS_REQUEST* Request, PRS_SMB_SCAN Scan,
    ULONG* FoundMask, ULONG* AppliedMask, NTSTATUS* WriteStatus)
{
    size_t Used = 0;
    ULONG CandidateApplied = 0;
    NTSTATUS Status;

    *WriteStatus = STATUS_SUCCESS;
    if (rs_smbios_table_validate(Scan->Work, Size, &Used) !=
        RS_SMBIOS_VALID || !Used || Used > Size)
        return 0;

    RtlCopyMemory(Scan->Original, Scan->Work, Used);
    Status = RsPatchPairs(Scan, 0, (ULONG)Used, Request, FoundMask,
        &CandidateApplied);
    if (Status != STATUS_SUCCESS)
        return 1;

    RsWriteDeviceChanges(Mapped, Scan->Original, Scan->Work, 0, (ULONG)Used);
    RtlZeroMemory(Scan->Original, Used);
    RsCopyDeviceMemory(Scan->Original, Mapped, Used);
    if (RtlCompareMemory(Scan->Original, Scan->Work, Used) != Used) {
        *WriteStatus = STATUS_UNSUCCESSFUL;
        return 1;
    }

    *AppliedMask |= CandidateApplied;
    ++g_SmbiosTables;
    return 1;
}

static VOID RsTryPhysicalValues(ULONG_PTR Value,
    const RS_SMBIOS_REQUEST* Request, PRS_SMB_SCAN Scan,
    ULONG* FoundMask, ULONG* AppliedMask, NTSTATUS* WriteStatus);

static int RsNameIsSmbios(const RS_SYS_MODULE* Module)
{
    ULONG Index;
    for (Index = 0; Index + 12 <= sizeof(Module->FullName); ++Index) {
        ULONG Inner;
        const char* Name = "mssmbios.sys";
        for (Inner = 0; Inner < 12; ++Inner) {
            UCHAR A = Module->FullName[Index + Inner];
            UCHAR B = (UCHAR)Name[Inner];
            if (A >= 'A' && A <= 'Z')
                A = (UCHAR)(A + ('a' - 'A'));
            if (A != B)
                break;
        }
        if (Inner == 12)
            return 1;
    }
    return 0;
}

static NTSTATUS RsScanImage(PRS_SMB_SCAN Scan,
    const RS_SMBIOS_REQUEST* Request, ULONG* FoundMask, ULONG* AppliedMask,
    NTSTATUS* WriteStatus)
{
    ULONG Size = 0x8000;
    ULONG Needed = 0;
    ULONG Attempt;
    ULONG Index;
    NTSTATUS Status = STATUS_INFO_LENGTH_MISMATCH;
    PRS_SYS_MODULES Modules = NULL;

    for (Attempt = 0; Attempt < 4; ++Attempt) {
        Modules = (PRS_SYS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            Size, RT_POOL_TAG_A);
        if (!Modules)
            return STATUS_INSUFFICIENT_RESOURCES;
        Status = ZwQuerySystemInformation(11, Modules, Size, &Needed);
        if (Status != STATUS_INFO_LENGTH_MISMATCH)
            break;
        ExFreePoolWithTag(Modules, RT_POOL_TAG_A);
        Modules = NULL;
        Size = Needed + 0x2000;
    }
    if (!Modules || !NT_SUCCESS(Status))
        goto Done;

    for (Index = 0; Index < Modules->Count; ++Index) {
        ULONG_PTR Base;
        ULONG Span;
        ULONG Offset;
        if (!RsNameIsSmbios(&Modules->Module[Index]))
            continue;
        Base = (ULONG_PTR)Modules->Module[Index].ImageBase;
        Span = Modules->Module[Index].ImageSize;
        if (Span > 0x40000)
            Span = 0x40000;

        for (Offset = 0; Offset < Span; Offset += 0x1000) {
            ULONG Inner;
            if (!NT_SUCCESS(RsCopyKernel(Scan->Pointers, Base + Offset,
                    0x1000, 0)))
                continue;
            for (Inner = 0; Inner + sizeof(ULONG_PTR) <= 0x1000;
                 Inner += sizeof(ULONG_PTR)) {
                ULONG_PTR Candidate = *(ULONG_PTR*)(Scan->Pointers + Inner);
                if (RsTryCandidate(Candidate, Request, Scan, FoundMask,
                        AppliedMask, WriteStatus)) {
                    if (*WriteStatus != STATUS_SUCCESS)
                        goto Done;
                }
                if (Candidate < 0xFFFF800000000000ULL) {
                    RsTryPhysicalValues(Candidate, Request, Scan, FoundMask,
                        AppliedMask, WriteStatus);
                    if (*WriteStatus != STATUS_SUCCESS)
                        goto Done;
                    continue;
                }
                if (!NT_SUCCESS(RsCopyKernel(Scan->Nested, Candidate,
                        0x400, 0)))
                    continue;
                {
                    ULONG Depth;
                    for (Depth = 0; Depth + sizeof(ULONG_PTR) <= 0x400;
                         Depth += sizeof(ULONG_PTR)) {
                        ULONG_PTR Second = *(ULONG_PTR*)(Scan->Nested + Depth);
                        if (RsTryCandidate(Second, Request, Scan, FoundMask,
                                AppliedMask, WriteStatus)) {
                            if (*WriteStatus != STATUS_SUCCESS)
                                goto Done;
                        }
                        RsTryPhysicalValues(Second, Request, Scan, FoundMask,
                            AppliedMask, WriteStatus);
                        if (*WriteStatus != STATUS_SUCCESS)
                            goto Done;
                        if (Scan->Candidates >= RS_MAX_CANDIDATES)
                            goto Done;
                    }
                }
                if (Scan->Candidates >= RS_MAX_CANDIDATES)
                    goto Done;
            }
        }
    }

Done:
    if (Modules)
        ExFreePoolWithTag(Modules, RT_POOL_TAG_A);
    return Scan->ValidTables ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static VOID RsScanBlockPrefix(ULONG_PTR Address, ULONG Span,
    const RS_SMBIOS_REQUEST* Request, PRS_SMB_SCAN Scan,
    ULONG* FoundMask, ULONG* AppliedMask, NTSTATUS* WriteStatus)
{
    ULONG Inner;
    if (!Span || !NT_SUCCESS(RsCopyKernel(Scan->Sweep, Address, Span, 0)))
        return;
    for (Inner = 0; Inner + Request->TablePrefixLength <= Span; ++Inner) {
        if (*(ULONG*)(Scan->Sweep + Inner) != *(ULONG*)Request->TablePrefix)
            continue;
        if (RtlCompareMemory(Scan->Sweep + Inner, Request->TablePrefix,
                Request->TablePrefixLength) != Request->TablePrefixLength)
            continue;
        RsTryCandidate(Address + Inner, Request, Scan, FoundMask,
            AppliedMask, WriteStatus);
        if (*WriteStatus != STATUS_SUCCESS)
            return;
    }
}

static VOID RsScanPagePrefix(ULONG_PTR Address,
    const RS_SMBIOS_REQUEST* Request, PRS_SMB_SCAN Scan,
    ULONG* FoundMask, ULONG* AppliedMask, NTSTATUS* WriteStatus)
{
    ULONG Inner;
    if (!NT_SUCCESS(RsCopyKernel(Scan->Pointers, Address, 0x1000, 0)))
        return;
    for (Inner = 0; Inner + Request->TablePrefixLength <= 0x1000; ++Inner) {
        if (*(ULONG*)(Scan->Pointers + Inner) !=
            *(ULONG*)Request->TablePrefix)
            continue;
        if (RtlCompareMemory(Scan->Pointers + Inner,
                Request->TablePrefix, Request->TablePrefixLength) !=
            Request->TablePrefixLength)
            continue;
        RsTryCandidate(Address + Inner, Request, Scan, FoundMask,
            AppliedMask, WriteStatus);
        if (*WriteStatus != STATUS_SUCCESS)
            return;
    }
}

static ULONG_PTR RsPhysicalSpanAvailable(const RS_SMB_SCAN* Scan,
    ULONG_PTR Address, ULONG_PTR Limit)
{
    ULONG Index;
    if (!Scan->PhysicalRanges || Address < 0x1000 || !Limit)
        return 0;
    for (Index = 0; Scan->PhysicalRanges[Index].BaseAddress.QuadPart ||
         Scan->PhysicalRanges[Index].NumberOfBytes.QuadPart; ++Index) {
        ULONG_PTR Base = (ULONG_PTR)Scan->PhysicalRanges[Index].BaseAddress.QuadPart;
        ULONG_PTR RangeBytes =
            (ULONG_PTR)Scan->PhysicalRanges[Index].NumberOfBytes.QuadPart;
        ULONG_PTR Offset;
        ULONG_PTR Available;
        if (Address < Base || !RangeBytes)
            continue;
        Offset = Address - Base;
        if (Offset >= RangeBytes)
            continue;
        Available = RangeBytes - Offset;
        return Available < Limit ? Available : Limit;
    }
    return 0;
}

static BOOLEAN RsPhysicalSpanContains(const RS_SMB_SCAN* Scan,
    ULONG_PTR Address, ULONG_PTR Bytes)
{
    return RsPhysicalSpanAvailable(Scan, Address, Bytes) == Bytes;
}

/* A raw kernel VA read by rs_smbios_table_validate is not SEH-guarded: the
 * driver is mapped by hand and has no exception tables, so a page that is not
 * resident faults.  Require every page of the span to be present. */
static BOOLEAN RsVirtualSpanResident(ULONG_PTR Address, ULONG Size)
{
    ULONG_PTR Page;
    ULONG_PTR Last;

    if (!Size)
        return FALSE;
    Last = Address + Size - 1;
    if (Last < Address)
        return FALSE;

    for (Page = Address & ~(ULONG_PTR)0xFFF; Page <= Last; Page += 0x1000) {
        if (!MmIsAddressValid((PVOID)Page))
            return FALSE;
        if (Last - Page < 0x1000)
            break;
    }
    return TRUE;
}

/* La lista de MmGetPhysicalMemoryRanges puede venir vacia o no cubrir la
 * region: en ese caso se mapea igual, porque MmMapIoSpaceEx sobre un rango
 * valido funciona aunque la lista no lo describa. */
static VOID RsTryPhysicalValue(ULONG_PTR Value,
    const RS_SMBIOS_REQUEST* Request, PRS_SMB_SCAN Scan,
    ULONG* FoundMask, ULONG* AppliedMask, NTSTATUS* WriteStatus)
{
    PHYSICAL_ADDRESS Physical;
    PUCHAR Map;

    if (Value >= 0xFFFF800000000000ULL || Value < 0x1000)
        return;
    Physical.QuadPart = (LONGLONG)Value;
    Map = (PUCHAR)MmMapIoSpace(Physical, 0x1000, MmNonCached);
    if (!Map)
        return;
    RsScanPagePrefix((ULONG_PTR)Map, Request, Scan, FoundMask,
        AppliedMask, WriteStatus);
    MmUnmapIoSpace(Map, 0x1000);
}

static VOID RsTryPhysicalValues(ULONG_PTR Value,
    const RS_SMBIOS_REQUEST* Request, PRS_SMB_SCAN Scan,
    ULONG* FoundMask, ULONG* AppliedMask, NTSTATUS* WriteStatus)
{
    ULONG Low = (ULONG)Value;
    ULONG High = (ULONG)(Value >> 32);

    RsTryPhysicalValue(Value, Request, Scan, FoundMask, AppliedMask,
        WriteStatus);
    if ((ULONG_PTR)Low != Value)
        RsTryPhysicalValue(Low, Request, Scan, FoundMask, AppliedMask,
            WriteStatus);
    if (High && (ULONG_PTR)High != Value)
        RsTryPhysicalValue(High, Request, Scan, FoundMask, AppliedMask,
            WriteStatus);
}

static ULONG_PTR RsGetNtoskrnlBase(VOID)
{
    ULONG Size = 0x8000;
    ULONG Needed = 0;
    ULONG Attempt;
    ULONG Index;
    NTSTATUS Status = STATUS_INFO_LENGTH_MISMATCH;
    PRS_SYS_MODULES Modules = NULL;
    ULONG_PTR Base = 0;

    for (Attempt = 0; Attempt < 4; ++Attempt) {
        Modules = (PRS_SYS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            Size, RT_POOL_TAG_A);
        if (!Modules)
            return 0;
        Status = ZwQuerySystemInformation(11, Modules, Size, &Needed);
        if (Status != STATUS_INFO_LENGTH_MISMATCH)
            break;
        ExFreePoolWithTag(Modules, RT_POOL_TAG_A);
        Modules = NULL;
        Size = Needed + 0x2000;
    }
    if (!Modules || !NT_SUCCESS(Status))
        goto Done;
    for (Index = 0; Index < Modules->Count; ++Index) {
        static const char Name[] = "ntoskrnl.exe";
        ULONG Offset;
        for (Offset = 0; Offset + sizeof(Name) <= sizeof(Modules->Module[Index].FullName);
             ++Offset) {
            ULONG Inner;
            for (Inner = 0; Inner < sizeof(Name) - 1; ++Inner) {
                UCHAR A = Modules->Module[Index].FullName[Offset + Inner];
                if (A >= 'A' && A <= 'Z') A = (UCHAR)(A + 0x20);
                if (A != (UCHAR)Name[Inner])
                    break;
            }
            if (Inner == sizeof(Name) - 1) {
                Base = (ULONG_PTR)Modules->Module[Index].ImageBase;
                goto Done;
            }
        }
    }

Done:
    if (Modules)
        ExFreePoolWithTag(Modules, RT_POOL_TAG_A);
    g_NtosBase = Base;
    return Base;
}

static VOID RsCopyDeviceMemory(volatile VOID* Destination,
    volatile const VOID* Source, SIZE_T Length)
{
    volatile UCHAR* From = (volatile UCHAR*)Source;
    volatile UCHAR* To = (volatile UCHAR*)Destination;
    while (Length--)
        *To++ = *From++;
}

static NTSTATUS RsWriteDeviceChanges(PUCHAR Mapped, const UCHAR* Before,
    const UCHAR* After, ULONG Start, ULONG End)
{
    ULONG Offset = Start;
    while (Offset < End) {
        ULONG RunEnd;
        if (Before[Offset] == After[Offset]) {
            ++Offset;
            continue;
        }
        RunEnd = Offset + 1;
        while (RunEnd < End && Before[RunEnd] != After[RunEnd])
            ++RunEnd;
        RsCopyDeviceMemory(Mapped + Offset, After + Offset,
            RunEnd - Offset);
        Offset = RunEnd;
    }
    return STATUS_SUCCESS;
}

static BOOLEAN RsPhysMaskMatch(const UCHAR* Bytes, const char* Mask)
{
    static const UCHAR Pattern[] = {
        0x48, 0x8B, 0x0D, 0, 0, 0, 0, 0x48, 0x85, 0xC9, 0x74, 0, 0x8B, 0x15
    };
    static const char MaskText[] = "xxx????xxxx?xx";
    ULONG Index;
    for (Index = 0; Index < sizeof(Pattern); ++Index) {
        if (MaskText[Index] == 'x' && Bytes[Index] != Pattern[Index])
            return FALSE;
    }
    return TRUE;
}

static VOID RsScanPhysicalTables(PRS_SMB_SCAN Scan,
    const RS_SMBIOS_REQUEST* Request, ULONG* FoundMask, ULONG* AppliedMask,
    NTSTATUS* WriteStatus)
{
    static const char Mask[] = "xxx????xxxx?xx";
    ULONG_PTR Base = RsGetNtoskrnlBase();
    PIMAGE_NT_HEADERS Nt;
    PIMAGE_SECTION_HEADER Section;
    ULONG Index;
    ULONG Matches = 0;

    if (!Base)
        return;
    g_PhysicalStatus = STATUS_NOT_FOUND;
    if (!NT_SUCCESS(RsCopyKernel(Scan->Sweep, Base, 0x1000, 0))) {
        g_PhysicalStatus = STATUS_PARTIAL_COPY;
        return;
    }
    if (((PIMAGE_DOS_HEADER)Scan->Sweep)->e_lfanew < 0 ||
        (ULONG)((PIMAGE_DOS_HEADER)Scan->Sweep)->e_lfanew >
            0x1000 - sizeof(IMAGE_NT_HEADERS)) {
        g_PhysicalStatus = STATUS_INVALID_IMAGE_FORMAT;
        return;
    }
    Nt = (PIMAGE_NT_HEADERS)(Scan->Sweep +
        ((PIMAGE_DOS_HEADER)Scan->Sweep)->e_lfanew);
    Section = IMAGE_FIRST_SECTION(Nt);
    if (Nt->Signature != IMAGE_NT_SIGNATURE ||
        !Nt->FileHeader.NumberOfSections ||
        (ULONG_PTR)Section - (ULONG_PTR)Scan->Sweep > 0x1000 ||
        Nt->FileHeader.NumberOfSections >
            (0x1000 - ((ULONG)((ULONG_PTR)Section -
                (ULONG_PTR)Scan->Sweep))) / sizeof(IMAGE_SECTION_HEADER)) {
        g_PhysicalStatus = STATUS_INVALID_IMAGE_FORMAT;
        return;
    }
    for (Index = 0; Index < Nt->FileHeader.NumberOfSections; ++Index, ++Section) {
        ULONG Offset;
        if (!((*(ULONG*)Section->Name == 'EGAP') ||
            (Section->Name[0] == '.' && Section->Name[1] == 't' &&
             Section->Name[2] == 'e' && Section->Name[3] == 'x' &&
             Section->Name[4] == 't')))
            continue;
        for (Offset = 0; Offset < Section->Misc.VirtualSize; Offset += 0x1000) {
            ULONG Span = Section->Misc.VirtualSize - Offset;
            ULONG Inner;
            if (Span > 0x1000)
                Span = 0x1000;
            if (!NT_SUCCESS(RsCopyKernel(Scan->Pointers,
                    Base + Section->VirtualAddress + Offset, Span, 0))) {
                g_PhysicalStatus = STATUS_PARTIAL_COPY;
                continue;
            }
            for (Inner = 0; Inner + 14 <= Span; ++Inner) {
                ULONG_PTR Candidate;
                PHYSICAL_ADDRESS Physical;
                ULONG_PTR LengthVariable;
                ULONG TableLength;
                ULONG Slot;
                ULONG Delta;
                ULONG MapSize;
                PUCHAR Map;
                PUCHAR MapData;
                PHYSICAL_ADDRESS OriginalPhysical;
                if (!RsPhysMaskMatch(Scan->Pointers + Inner, Mask))
                    continue;
                Slot = Matches++;
                Candidate = Base + Section->VirtualAddress + Offset + Inner + 7 +
                    *(LONG*)(Scan->Pointers + Inner + 3);
                if (Slot == 0)
                    g_PhysicalVariable0 = Candidate;
                else if (Slot == 1)
                    g_PhysicalVariable1 = Candidate;
                if (!NT_SUCCESS(RsCopyKernel(&Physical, Candidate,
                        sizeof(Physical), 0)) || !Physical.QuadPart)
                    continue;
                if (Slot == 0)
                    g_PhysicalValue0 = Physical.QuadPart;
                else if (Slot == 1)
                    g_PhysicalValue1 = Physical.QuadPart;
                LengthVariable = Base + Section->VirtualAddress + Offset +
                    Inner + 18 + *(LONG*)(Scan->Pointers + Inner + 14);
                if (!NT_SUCCESS(RsCopyKernel(&TableLength, LengthVariable,
                        sizeof(TableLength), 0)) ||
                    TableLength < 8 || TableLength > RS_SMBIOS_MAX) {
                    g_PhysicalStatus = STATUS_INVALID_BUFFER_SIZE;
                    continue;
                }
                if (Slot == 0)
                    g_PhysicalLength0 = TableLength;
                else if (Slot == 1)
                    g_PhysicalLength1 = TableLength;
                if (Physical.QuadPart >= 0xFFFF800000000000ULL) {
                    UCHAR* Probe = Slot == 0 ? g_PhysicalProbe0 :
                        g_PhysicalProbe1;
                    ULONG ProbeSpan = TableLength < 32 ? TableLength : 32;
                    int Valid;
                    if (!RsVirtualSpanResident((ULONG_PTR)Physical.QuadPart,
                            TableLength)) {
                        if (Slot == 0)
                            g_PhysicalValidate0 = STATUS_INVALID_ADDRESS;
                        else
                            g_PhysicalValidate1 = STATUS_INVALID_ADDRESS;
                        g_PhysicalStatus = STATUS_INVALID_ADDRESS;
                        continue;
                    }
                    Valid = rs_smbios_table_validate(
                        (PVOID)(ULONG_PTR)Physical.QuadPart, TableLength, NULL);
                    RsCopyKernel(Probe, (ULONG_PTR)Physical.QuadPart,
                        ProbeSpan, 0);
                    if (Slot == 0) {
                        g_PhysicalAvailable0 = 0x1000;
                        g_PhysicalMapStatus0 = STATUS_SUCCESS;
                        g_PhysicalValidate0 = Valid == RS_SMBIOS_VALID ?
                            STATUS_SUCCESS : STATUS_INVALID_IMAGE_FORMAT;
                    } else {
                        g_PhysicalAvailable1 = 0x1000;
                        g_PhysicalMapStatus1 = STATUS_SUCCESS;
                        g_PhysicalValidate1 = Valid == RS_SMBIOS_VALID ?
                            STATUS_SUCCESS : STATUS_INVALID_IMAGE_FORMAT;
                    }
                    if (RsTryCandidate((ULONG_PTR)Physical.QuadPart, Request,
                            Scan, FoundMask, AppliedMask, WriteStatus)) {
                        if (*WriteStatus != STATUS_SUCCESS) {
                            g_PhysicalStatus = *WriteStatus;
                            g_PhysicalPages = Matches;
                            return;
                        }
                        if (*AppliedMask) {
                            g_PhysicalStatus = STATUS_SUCCESS;
                            g_PhysicalPages = Matches;
                            return;
                        }
                    }
                    g_PhysicalStatus = STATUS_INVALID_IMAGE_FORMAT;
                    continue;
                }
                OriginalPhysical = Physical;

                /* La lista de regiones puede venir vacia: si no cubre el rango
                 * se mapea igual, y solo se recorta cuando si lo cubre en
                 * parte. */
                if (!RsPhysicalSpanContains(Scan,
                        (ULONG_PTR)OriginalPhysical.QuadPart, TableLength)) {
                    ULONG_PTR Available = RsPhysicalSpanAvailable(Scan,
                        (ULONG_PTR)OriginalPhysical.QuadPart, TableLength);
                    if (Available >= 8)
                        TableLength = (ULONG)Available;
                }

                Delta = Physical.LowPart & 0xFFF;
                Physical.QuadPart &= ~0xFFFLL;
                if (Slot == 0)
                    g_PhysicalAvailable0 = (ULONG)RsPhysicalSpanAvailable(
                        Scan, (ULONG_PTR)Physical.QuadPart, 0x8000);
                else if (Slot == 1)
                    g_PhysicalAvailable1 = (ULONG)RsPhysicalSpanAvailable(
                        Scan, (ULONG_PTR)Physical.QuadPart, 0x8000);
                MapSize = TableLength;
                Map = (PUCHAR)MmMapIoSpaceEx(OriginalPhysical, MapSize,
                    MmNonCached);
                if (Map) {
                    MapData = Map;
                } else {
                    MapSize = TableLength + Delta;
                    Map = (PUCHAR)MmMapIoSpace(Physical, MapSize, MmNonCached);
                    MapData = Map ? Map + Delta : NULL;
                }
                if (!Map || !MapData) {
                    if (Slot == 0)
                        g_PhysicalMapStatus0 = STATUS_NO_SUCH_DEVICE;
                    else if (Slot == 1)
                        g_PhysicalMapStatus1 = STATUS_NO_SUCH_DEVICE;
                    g_PhysicalStatus = STATUS_NO_SUCH_DEVICE;
                    continue;
                }
                {
                    size_t Used = 0;
                    int Valid;
                    UCHAR* Probe = Slot == 0 ? g_PhysicalProbe0 :
                        g_PhysicalProbe1;
                    ULONG ProbeSpan = TableLength < 32 ? TableLength : 32;
                    if (Slot == 0)
                        g_PhysicalMapStatus0 = STATUS_SUCCESS;
                    else if (Slot == 1)
                        g_PhysicalMapStatus1 = STATUS_SUCCESS;
                    RsCopyDeviceMemory(Scan->Work, MapData, TableLength);
                    RtlCopyMemory(Probe, Scan->Work, ProbeSpan);
                    Valid = rs_smbios_table_validate(Scan->Work, TableLength,
                        &Used);
                    if (Slot == 0)
                        g_PhysicalValidate0 = Valid == RS_SMBIOS_VALID ?
                            STATUS_SUCCESS : STATUS_INVALID_IMAGE_FORMAT;
                    else if (Slot == 1)
                        g_PhysicalValidate1 = Valid == RS_SMBIOS_VALID ?
                            STATUS_SUCCESS : STATUS_INVALID_IMAGE_FORMAT;
                    if (Valid != RS_SMBIOS_VALID) {
                        g_PhysicalStatus = STATUS_INVALID_IMAGE_FORMAT;
                        MmUnmapIoSpace(Map, MapSize);
                        continue;
                    }
                    {
UCHAR Serial[RS_SERIAL_CAP];
ULONG BeforeFound = *FoundMask;
ULONG BeforeApplied = *AppliedMask;
NTSTATUS CandidateWrite = STATUS_SUCCESS;
int Result;
RtlZeroMemory(Serial, sizeof(Serial));
rs_smbios_get_serial(Scan->Work, TableLength, 1,
(char*)Serial, sizeof(Serial));
Result = RsTryMappedTable(MapData, TableLength, Request,
    Scan, FoundMask, AppliedMask, &CandidateWrite);
if (Slot == 0) {
g_PhysicalResult0 = Result;
g_PhysicalFound0 = *FoundMask ^ BeforeFound;
g_PhysicalApplied0 = *AppliedMask ^ BeforeApplied;
g_PhysicalWrite0 = CandidateWrite;
RtlCopyMemory(g_PhysicalSystem0, Serial,
sizeof(g_PhysicalSystem0));
} else if (Slot == 1) {
g_PhysicalResult1 = Result;
g_PhysicalFound1 = *FoundMask ^ BeforeFound;
g_PhysicalApplied1 = *AppliedMask ^ BeforeApplied;
g_PhysicalWrite1 = CandidateWrite;
RtlCopyMemory(g_PhysicalSystem1, Serial,
sizeof(g_PhysicalSystem1));
}
if (Result) {
*WriteStatus = CandidateWrite;
}
}
                    MmUnmapIoSpace(Map, MapSize);
                    if (*AppliedMask || *WriteStatus != STATUS_SUCCESS) {
                        g_PhysicalStatus = STATUS_SUCCESS;
                        g_PhysicalPages = Matches;
                        return;
                    }
                }
            }
        }
    }
    g_PhysicalPages = Matches;
}

typedef struct _RS_BIGPOOL_INFO {
    ULONG Count;
    ULONG Pad;
    UCHAR Entries[1];
} RS_BIGPOOL_INFO, *PRS_BIGPOOL_INFO;

/* SystemBigPoolInformation exposes allocation addresses without a whole-pool
 * sweep. Entry strides differ by Windows release; derive the stride from the
 * returned byte count and accept only layouts we understand. */
static NTSTATUS RsScanBigPools(PRS_SMB_SCAN Scan,
    const RS_SMBIOS_REQUEST* Request, ULONG* FoundMask, ULONG* AppliedMask,
    NTSTATUS* WriteStatus)
{
    ULONG Size = 0x8000;
    ULONG Needed = 0;
    ULONG Attempt;
    ULONG Index;
    NTSTATUS Status = STATUS_INFO_LENGTH_MISMATCH;
    PRS_BIGPOOL_INFO Info = NULL;
    ULONG Stride;
    ULONG Pages = 0;

    for (Attempt = 0; Attempt < 4; ++Attempt) {
        Info = (PRS_BIGPOOL_INFO)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            Size, RT_POOL_TAG_A);
        if (!Info) {
            g_BigPoolStatus = STATUS_INSUFFICIENT_RESOURCES;
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        Status = ZwQuerySystemInformation(0x42, Info, Size, &Needed);
        g_BigPoolStatus = Status;
        if (Status != STATUS_INFO_LENGTH_MISMATCH)
            break;
        ExFreePoolWithTag(Info, RT_POOL_TAG_A);
        Info = NULL;
        Size = Needed + 0x2000;
    }
    if (!Info || !NT_SUCCESS(Status))
        goto Done;
    if (!Info->Count || Info->Count > 0x100000 ||
        Needed < (ULONG)FIELD_OFFSET(RS_BIGPOOL_INFO, Entries)) {
        g_BigPoolStatus = STATUS_NOT_SUPPORTED;
        goto Done;
    }
    g_BigPoolCount = Info->Count;

    Stride = (Needed - (ULONG)FIELD_OFFSET(RS_BIGPOOL_INFO, Entries)) / Info->Count;
    if (Stride != 24 && Stride != 32) {
        g_BigPoolStatus = STATUS_NOT_SUPPORTED;
        goto Done;
    }
    g_BigPoolStride = Stride;

    for (Index = 0; Index < Info->Count; ++Index) {
        PUCHAR Entry = Info->Entries + (ULONG_PTR)Index * Stride;
        ULONG_PTR Base = *(ULONG_PTR*)Entry;
        ULONG_PTR Bytes = *(ULONG_PTR*)(Entry + sizeof(ULONG_PTR));
        ULONG_PTR Start = Base > 0x4000 ? Base - 0x4000 : Base;
        ULONG_PTR Span = (Bytes > 0x10000 ? 0x10000 : Bytes) + 0x8000;

        /* Scan the allocation and a small neighborhood, not an unbounded
         * virtual-address span that can contain terabytes of empty space. */
        RsScanBlockPrefix(Start, (ULONG)Span, Request, Scan, FoundMask,
            AppliedMask, WriteStatus);
        Pages += (ULONG)(Span / 0x1000);
        g_BigPoolPages = Pages;
        if (*WriteStatus != STATUS_SUCCESS)
            goto Done;
    }

Done:
    g_BigPoolPages = Pages;
    if (Info)
        ExFreePoolWithTag(Info, RT_POOL_TAG_A);
    return Scan->ValidTables ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS RsScanExtension(PRS_SMB_SCAN Scan,
    const RS_SMBIOS_REQUEST* Request, ULONG* FoundMask, ULONG* AppliedMask,
    NTSTATUS* WriteStatus)
{
    static const WCHAR DriverName[] = L"\\Driver\\mssmbios";
    UNICODE_STRING Name;
    POBJECT_TYPE DriverType;
    PDRIVER_OBJECT SmbiosDriver = NULL;
    PDEVICE_OBJECT Device = NULL;
    PDEVICE_OBJECT Current;
    NTSTATUS Status;

    if (!g_DriverObject)
        return STATUS_NOT_FOUND;
    DriverType = ObGetObjectType(g_DriverObject);
    if (!DriverType)
        return STATUS_NOT_SUPPORTED;

    RtlInitUnicodeString(&Name, DriverName);
    Status = ObReferenceObjectByName(&Name, OBJ_CASE_INSENSITIVE, NULL, 0,
        DriverType, KernelMode, NULL, &SmbiosDriver);
    if (!NT_SUCCESS(Status) || !SmbiosDriver)
        return Status;

    if (!NT_SUCCESS(RsCopyKernel(&Device,
            (ULONG_PTR)SmbiosDriver + FIELD_OFFSET(DRIVER_OBJECT, DeviceObject),
            sizeof(Device), 0)))
        Device = NULL;

    for (Current = Device; Current;) {
        PDEVICE_OBJECT Next = NULL;
        ULONG Offset;

        if (!NT_SUCCESS(RsCopyKernel(&Next,
                (ULONG_PTR)Current + FIELD_OFFSET(DEVICE_OBJECT, NextDevice),
                sizeof(Next), 0)))
            break;
        if (!NT_SUCCESS(RsCopyKernel(Scan->Pointers,
                (ULONG_PTR)Current + FIELD_OFFSET(DEVICE_OBJECT, DeviceExtension),
                0x1000, 0))) {
            Current = Next;
            continue;
        }

        for (Offset = 0; Offset + sizeof(ULONG_PTR) <= 0x1000;
             Offset += sizeof(ULONG_PTR)) {
            ULONG_PTR Candidate = *(ULONG_PTR*)(Scan->Pointers + Offset);
            ULONG Inner;
            if (RsTryCandidate(Candidate, Request, Scan, FoundMask,
                    AppliedMask, WriteStatus)) {
                if (*WriteStatus != STATUS_SUCCESS)
                    goto Done;
            }
            if (Candidate < 0xFFFF800000000000ULL) {
                RsTryPhysicalValues(Candidate, Request, Scan, FoundMask,
                    AppliedMask, WriteStatus);
                continue;
            }
            if (!NT_SUCCESS(RsCopyKernel(Scan->Nested, Candidate,
                    0x400, 0)))
                continue;
            for (Inner = 0; Inner + sizeof(ULONG_PTR) <= 0x400;
                 Inner += sizeof(ULONG_PTR)) {
                ULONG_PTR Second = *(ULONG_PTR*)(Scan->Nested + Inner);
                if (Second == Candidate)
                    continue;
                if (RsTryCandidate(Second, Request, Scan, FoundMask,
                        AppliedMask, WriteStatus)) {
                    if (*WriteStatus != STATUS_SUCCESS)
                        goto Done;
                }
                RsTryPhysicalValues(Second, Request, Scan, FoundMask,
                    AppliedMask, WriteStatus);
                if (*WriteStatus != STATUS_SUCCESS)
                    goto Done;
                if (Scan->Candidates >= RS_MAX_CANDIDATES)
                    goto Done;
            }
        }
        Current = Next;
    }

    Status = Scan->ValidTables ? STATUS_SUCCESS : STATUS_NOT_FOUND;
Done:
    ObfDereferenceObject(SmbiosDriver);
    return Status;
}

NTSTATUS RsHandleSmbios(PVOID Buffer, ULONG InputLength, ULONG OutputLength,
    PULONG Information)
{
    RS_SMBIOS_REQUEST Request;
    RS_SMBIOS_REPLY Reply;
    RS_SMB_SCAN Scan;
    NTSTATUS Status;
    ULONG FoundMask = 0;
    ULONG AppliedMask = 0;
    NTSTATUS WriteStatus = STATUS_SUCCESS;

    if (InputLength < sizeof(RS_SMBIOS_REQUEST) ||
        KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_PARAMETER;

    RtlCopyMemory(&Request, Buffer, sizeof(Request));
    RsWmiConfigure(&Request);
    g_FirmwareHookStatus = RsFirmwareHook();
    RsFirmwareConfigure(&Request);
    Request.System.Current[RS_SERIAL_CAP - 1] = 0;
    Request.System.Replacement[RS_SERIAL_CAP - 1] = 0;
    Request.Board.Current[RS_SERIAL_CAP - 1] = 0;
    Request.Board.Replacement[RS_SERIAL_CAP - 1] = 0;
    Request.Chassis.Current[RS_SERIAL_CAP - 1] = 0;
    Request.Chassis.Replacement[RS_SERIAL_CAP - 1] = 0;
    if (!RsValidatePair(&Request.System) || !RsValidatePair(&Request.Board) ||
        !RsValidatePair(&Request.Chassis))
        return STATUS_INVALID_PARAMETER;
    {
        ULONG Identity;
        for (Identity = 0; Identity < RS_BIOS_FIELD_COUNT; ++Identity) {
            if (!RsValidatePair(&Request.Identity[Identity]))
                return STATUS_INVALID_PARAMETER;
        }
    }
    if (!Request.System.Current[0] && !Request.Board.Current[0] &&
        !Request.Chassis.Current[0] && !Request.Identity[0].Current[0] &&
        !Request.Identity[1].Current[0] && !Request.Identity[2].Current[0] &&
        !Request.SystemUuidCurrent[0] && !Request.SystemUuidCurrent[1] &&
        !Request.SystemUuidCurrent[2] && !Request.SystemUuidCurrent[3])
        return STATUS_INVALID_PARAMETER;
    if (Request.TablePrefixLength < 8 || Request.TablePrefixLength > 16)
        return STATUS_INVALID_PARAMETER;

    g_SmbCandidates = 0;
    g_SmbValidTables = 0;
    g_SmbiosTables = 0;
    g_BigPoolCount = 0;
    g_BigPoolStride = 0;
    g_BigPoolStatus = STATUS_NOT_FOUND;
    g_ExtensionStatus = STATUS_NOT_FOUND;
    g_ImageStatus = STATUS_NOT_FOUND;
    g_BigPoolPages = 0;
    g_PhysicalPages = 0;
    g_PhysicalVariable0 = 0;
    g_PhysicalValue0 = 0;
    g_PhysicalVariable1 = 0;
    g_PhysicalValue1 = 0;
    g_PhysicalAvailable0 = 0;
    g_PhysicalAvailable1 = 0;
    g_PhysicalLength0 = 0;
    g_PhysicalLength1 = 0;
    g_PhysicalMapStatus0 = STATUS_NOT_FOUND;
    g_PhysicalMapStatus1 = STATUS_NOT_FOUND;
    g_PhysicalValidate0 = STATUS_NOT_FOUND;
    g_PhysicalValidate1 = STATUS_NOT_FOUND;
    RtlZeroMemory(g_PhysicalProbe0, sizeof(g_PhysicalProbe0));
    RtlZeroMemory(g_PhysicalProbe1, sizeof(g_PhysicalProbe1));
    g_PhysicalResult0 = STATUS_NOT_FOUND;
    g_PhysicalResult1 = STATUS_NOT_FOUND;
    g_PhysicalFound0 = 0;
    g_PhysicalFound1 = 0;
    g_PhysicalApplied0 = 0;
    g_PhysicalApplied1 = 0;
    g_PhysicalWrite0 = STATUS_NOT_FOUND;
    g_PhysicalWrite1 = STATUS_NOT_FOUND;
    RtlZeroMemory(g_PhysicalSystem0, sizeof(g_PhysicalSystem0));
    RtlZeroMemory(g_PhysicalSystem1, sizeof(g_PhysicalSystem1));

    RtlZeroMemory(&Scan, sizeof(Scan));
    Scan.Work = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        RS_BUFFER_SIZE, RT_POOL_TAG_A);
    Scan.Original = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        RS_BUFFER_SIZE, RT_POOL_TAG_A);
    Scan.Pointers = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        0x1000, RT_POOL_TAG_A);
    Scan.Nested = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        0x400, RT_POOL_TAG_A);
    Scan.Sweep = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        0x100000, RT_POOL_TAG_A);
    if (!Scan.Work || !Scan.Original || !Scan.Pointers || !Scan.Nested ||
        !Scan.Sweep) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Done;
    }
    Scan.PhysicalRanges = MmGetPhysicalMemoryRanges();

    Scan.Candidates = 0;
    RsScanPhysicalTables(&Scan, &Request, &FoundMask, &AppliedMask,
        &WriteStatus);
    g_SmbCandidates += Scan.Candidates;
    if (NT_SUCCESS(WriteStatus)) {
        Scan.Candidates = 0;
        Status = RsScanExtension(&Scan, &Request, &FoundMask, &AppliedMask,
            &WriteStatus);
        g_ExtensionStatus = Status;
        g_SmbCandidates += Scan.Candidates;
    }
    if (NT_SUCCESS(WriteStatus)) {
        Scan.Candidates = 0;
        Status = RsScanBigPools(&Scan, &Request, &FoundMask, &AppliedMask,
            &WriteStatus);
        g_SmbCandidates += Scan.Candidates;
    }
    if (NT_SUCCESS(WriteStatus)) {
        Scan.Candidates = 0;
        Status = RsScanImage(&Scan, &Request, &FoundMask, &AppliedMask,
            &WriteStatus);
        g_ImageStatus = Status;
        g_SmbCandidates += Scan.Candidates;
    }
    g_SmbValidTables = Scan.ValidTables;
    if (!NT_SUCCESS(WriteStatus))
        Status = WriteStatus;
    else if (Scan.ValidTables)
        Status = STATUS_SUCCESS;
    else if (NT_SUCCESS(Status))
        Status = STATUS_NOT_FOUND;

Done:
    if (Scan.Work)
        ExFreePoolWithTag(Scan.Work, RT_POOL_TAG_A);
    if (Scan.Original)
        ExFreePoolWithTag(Scan.Original, RT_POOL_TAG_A);
    if (Scan.Pointers)
        ExFreePoolWithTag(Scan.Pointers, RT_POOL_TAG_A);
    if (Scan.Nested)
        ExFreePoolWithTag(Scan.Nested, RT_POOL_TAG_A);
    if (Scan.Sweep)
        ExFreePoolWithTag(Scan.Sweep, RT_POOL_TAG_A);
    if (Scan.PhysicalRanges)
        ExFreePool(Scan.PhysicalRanges);

    g_LastSmbiosStatus = Status;
    if (OutputLength >= sizeof(RS_SMBIOS_REPLY)) {
        Reply.FoundMask = FoundMask;
        Reply.AppliedMask = AppliedMask;
        RtlCopyMemory(Buffer, &Reply, sizeof(Reply));
        *Information = sizeof(Reply);
    }
    return Status;
}