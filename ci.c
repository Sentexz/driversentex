/* ci.c - Driver Signature Enforcement bookkeeping.
 *
 * The anti-cheat refuses to start while the class 103 query
 * (SystemCodeIntegrityInformation) reports the test-signing bit, yet this very
 * driver only loads while test signing is on. The bit is therefore cleared in
 * memory once the driver is resident:
 *
 *   1. ci.dll publishes the option word from two identical policy-refresh
 *      stores of the immediate 0x206. Both immediates are rewritten to 0x204,
 *      which drops RS_CI_OPTION_TESTSIGN from the word they hand out.
 *   2. The .data page range is swept for small flag dwords carrying bit 0x2
 *      (the live copy, g_CiOptions at RVA 0x39238, lives there) and the bit is
 *      cleared in place.
 *   3. The class 103 query is issued and its answer returned, so the caller
 *      sees the same value the anti-cheat would see.
 *
 * Every write runs inside a CR0.WP window: the ci image text and .data are
 * mapped read-only, and a plain store bugchecks with 0xBE.
 *
 * The stage word is 0xE00A0000 | flags | (hits << 8) so a run tells which part
 * of the locator failed and how many .data candidates were touched.  g_CiActive
 * only goes to 1 when the bit is really gone, so the client can trust it.
 */
#include "rs_internal.h"
#include <intrin.h>

#define RS_CI_INFO_CLASS      103UL
#define RS_CI_SYSTEM_MODULES  11UL
#define RS_CI_OPTION_TESTSIGN 0x00000002UL
#define RS_CI_STAGE           0xE00A0000UL
#define RS_CI_STAGE_NO_MODULE 0x0001UL
#define RS_CI_STAGE_NO_PE     0x0002UL
#define RS_CI_STAGE_SITE_ONE  0x0004UL
#define RS_CI_STAGE_SITE_TWO  0x0008UL
#define RS_CI_STAGE_QUERY     0x0010UL
#define RS_CI_PATCH_ONE       0xCF1A7UL
#define RS_CI_PATCH_TWO       0xCF1D9UL
#define RS_CI_PATCH_SKIP      3UL          /* C7 45 E0 | imm32 */
#define RS_CI_SCAN_RVA        0x38000UL
#define RS_CI_SCAN_SIZE       0x3000UL
#define RS_CI_MAXHIT          256UL
#define RS_CI_VALUE_LIMIT     0x1000UL
#define RS_CI_TAG             'cSRM'
#define RS_CI_MODULE_MAX      0x200000UL

typedef struct _RS_CI_INFO {
    ULONG Length;
    ULONG Options;
} RS_CI_INFO, *PRS_CI_INFO;

typedef struct _RS_CI_HIT {
    ULONG_PTR Address;
    ULONG Old;
} RS_CI_HIT, *PRS_CI_HIT;

typedef struct _RS_CI_MODULE {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RS_CI_MODULE, *PRS_CI_MODULE;

typedef struct _RS_CI_MODULES {
    ULONG NumberOfModules;
    RS_CI_MODULE Modules[1];
} RS_CI_MODULES, *PRS_CI_MODULES;

volatile LONG g_CiActive = 0;
LONG g_CiCleanStatus = 0;

static PUCHAR g_CiBase = NULL;
static ULONG g_CiSize = 0;
static ULONG g_CiHits = 0;
static ULONG g_CiPatched = 0;
static RS_CI_HIT g_CiTable[RS_CI_MAXHIT];

static VOID RsCiWpOff(ULONG_PTR* Cr0)
{
    *Cr0 = __readcr0();
    _disable();
    __writecr0(*Cr0 & ~0x10000UL);
}

static VOID RsCiWpOn(ULONG_PTR Cr0)
{
    __writecr0(Cr0);
    _enable();
}

static NTSTATUS RsCiStore(PVOID Target, const UCHAR* Source, ULONG Length)
{
    ULONG_PTR Cr0;

    if (!Target || !Source || !Length)
        return STATUS_INVALID_PARAMETER;
    RsCiWpOff(&Cr0);
    RtlCopyMemory(Target, Source, Length);
    RsCiWpOn(Cr0);
    return STATUS_SUCCESS;
}

static NTSTATUS RsCiStoreValue(ULONG Rva, ULONG Value)
{
    UCHAR Bytes[sizeof(ULONG)];

    if (!g_CiBase || Rva + sizeof(ULONG) > g_CiSize)
        return STATUS_INVALID_ADDRESS;
    RtlCopyMemory(Bytes, &Value, sizeof(Bytes));
    return RsCiStore(g_CiBase + Rva, Bytes, sizeof(Bytes));
}

static NTSTATUS RsCiLoad(PVOID Local, ULONG Rva, SIZE_T Size)
{
    if (!g_CiBase || Rva + Size > g_CiSize)
        return STATUS_INVALID_ADDRESS;
    return RsCopyKernel(Local, (ULONG_PTR)(g_CiBase + Rva), Size, 0);
}

static BOOLEAN RsCiNameMatches(const UCHAR* Path)
{
    static const UCHAR Suffix[] = "ci.dll";
    SIZE_T Length = 0;
    ULONG Index;

    while (Path[Length] && Length < 260)
        ++Length;
    if (Length < sizeof(Suffix) - 1)
        return FALSE;
    Path += Length - (sizeof(Suffix) - 1);
    for (Index = 0; Index < sizeof(Suffix) - 1; ++Index) {
        UCHAR Left = Path[Index];
        UCHAR Right = Suffix[Index];
        if (Left >= 'A' && Left <= 'Z')
            Left = (UCHAR)(Left + 32);
        if (Left != Right)
            return FALSE;
    }
    return TRUE;
}

/* Walks the module list for ci.dll.  The image is not exported through any
 * routine lookup that helps here: MmGetSystemRoutineAddress only searches
 * ntoskrnl and hal, so the list is the only route. */
static NTSTATUS RsCiFindModule(VOID)
{
    ULONG Size = 0x8000;
    PRS_CI_MODULES Modules = NULL;
    NTSTATUS Status = STATUS_INFO_LENGTH_MISMATCH;
    ULONG Index;

    g_CiBase = NULL;
    g_CiSize = 0;

    while (Size <= RS_CI_MODULE_MAX) {
        Modules = (PRS_CI_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED, Size,
            RS_CI_TAG);
        if (!Modules)
            return STATUS_INSUFFICIENT_RESOURCES;
        Status = ZwQuerySystemInformation(RS_CI_SYSTEM_MODULES, Modules, Size,
            &Size);
        if (Status != STATUS_INFO_LENGTH_MISMATCH)
            break;
        ExFreePoolWithTag(Modules, RS_CI_TAG);
        Modules = NULL;
        Size *= 2;
    }
    if (!Modules)
        return STATUS_INFO_LENGTH_MISMATCH;
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(Modules, RS_CI_TAG);
        return Status;
    }

    for (Index = 0; Index < Modules->NumberOfModules; ++Index) {
        PRS_CI_MODULE Entry = &Modules->Modules[Index];
        if (!Entry->ImageBase || Entry->ImageSize < 0x1000)
            continue;
        if (!RsCiNameMatches(Entry->FullPathName))
            continue;
        g_CiBase = (PUCHAR)Entry->ImageBase;
        g_CiSize = Entry->ImageSize;
        break;
    }
    ExFreePoolWithTag(Modules, RS_CI_TAG);
    return g_CiBase ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS RsCiValidateImage(VOID)
{
    ULONG Signature = 0;
    ULONG Header = 0;
    NTSTATUS Status;

    if ((ULONG_PTR)g_CiBase < 0xFFFF800000000000ULL)
        return STATUS_INVALID_ADDRESS;

    Status = RsCiLoad(&Signature, 0, sizeof(Signature));
    if (!NT_SUCCESS(Status) || Signature != 0x5A4D)
        return STATUS_INVALID_IMAGE_FORMAT;
    Status = RsCiLoad(&Header, 0x3C, sizeof(Header));
    if (!NT_SUCCESS(Status) || Header + 4 > g_CiSize)
        return STATUS_INVALID_IMAGE_FORMAT;
    Status = RsCiLoad(&Signature, Header, sizeof(Signature));
    if (!NT_SUCCESS(Status) || Signature != 0x00004550)
        return STATUS_INVALID_IMAGE_FORMAT;
    return STATUS_SUCCESS;
}

/* Rewrites one `mov dword ptr [rbp-20h], 206h` immediate to 204h. */
static ULONG RsCiPatchSite(ULONG Rva)
{
    UCHAR Opcode = 0;
    ULONG Immediate = 0;

    if (!NT_SUCCESS(RsCiLoad(&Opcode, Rva, sizeof(Opcode))) ||
        !NT_SUCCESS(RsCiLoad(&Immediate, Rva + RS_CI_PATCH_SKIP,
            sizeof(Immediate))))
        return 0;
    if (Opcode != 0xC7 || Immediate != 0x206)
        return 0;
    if (!NT_SUCCESS(RsCiStoreValue(Rva + RS_CI_PATCH_SKIP, 0x204)))
        return 0;
    return 1;
}

/* Clears bit 0x2 on every small flag dword in the .data window.  Values above
 * RS_CI_VALUE_LIMIT are pointers or counters and are left alone. */
static ULONG RsCiSweepData(VOID)
{
    ULONG Offset;
    ULONG Hits = 0;

    for (Offset = 0; Offset + sizeof(ULONG) <= RS_CI_SCAN_SIZE; Offset += 4) {
        ULONG Value = 0;
        ULONG Cleared;

        if (RS_CI_SCAN_RVA + Offset + sizeof(ULONG) > g_CiSize)
            break;
        if (!NT_SUCCESS(RsCiLoad(&Value, RS_CI_SCAN_RVA + Offset,
                sizeof(Value))))
            continue;
        if (!(Value & RS_CI_OPTION_TESTSIGN) || Value > RS_CI_VALUE_LIMIT ||
            Value == RS_CI_OPTION_TESTSIGN)
            continue;
        if (Hits >= RS_CI_MAXHIT)
            break;
        Cleared = Value & ~RS_CI_OPTION_TESTSIGN;
        if (!NT_SUCCESS(RsCiStoreValue(RS_CI_SCAN_RVA + Offset, Cleared)))
            continue;
        g_CiTable[Hits].Address = (ULONG_PTR)(g_CiBase + RS_CI_SCAN_RVA + Offset);
        g_CiTable[Hits].Old = Value;
        ++Hits;
    }
    return Hits;
}

static NTSTATUS RsCiQueryOptions(PULONG Options)
{
    RS_CI_INFO Info;
    ULONG Returned = 0;
    NTSTATUS Status;

    *Options = 0;
    RtlZeroMemory(&Info, sizeof(Info));
    Info.Length = sizeof(Info);
    Status = ZwQuerySystemInformation(RS_CI_INFO_CLASS, &Info, sizeof(Info),
        &Returned);
    if (NT_SUCCESS(Status))
        *Options = Info.Options;
    return Status;
}

NTSTATUS RsCiClean(VOID)
{
    ULONG Options = 0;
    ULONG Stage = RS_CI_STAGE;
    NTSTATUS Status;

    if (KeGetCurrentIrql() > PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;

    if (InterlockedCompareExchange(&g_CiActive, 1, 1)) {
        Status = RsCiQueryOptions(&Options);
        if (NT_SUCCESS(Status))
            g_CiCleanStatus = (LONG)Options;
        return Status;
    }

    g_CiHits = 0;
    g_CiPatched = 0;

    Status = RsCiFindModule();
    if (!NT_SUCCESS(Status)) {
        Stage |= RS_CI_STAGE_NO_MODULE;
        g_CiCleanStatus = (LONG)Stage;
        return Status;
    }
    if (!NT_SUCCESS(RsCiValidateImage())) {
        Stage |= RS_CI_STAGE_NO_PE;
        g_CiCleanStatus = (LONG)Stage;
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    g_CiPatched |= RsCiPatchSite(RS_CI_PATCH_ONE) ? 1UL : 0UL;
    g_CiPatched |= RsCiPatchSite(RS_CI_PATCH_TWO) ? 2UL : 0UL;
    if (!(g_CiPatched & 1UL))
        Stage |= RS_CI_STAGE_SITE_ONE;
    if (!(g_CiPatched & 2UL))
        Stage |= RS_CI_STAGE_SITE_TWO;

    g_CiHits = RsCiSweepData();

    Status = RsCiQueryOptions(&Options);
    if (!NT_SUCCESS(Status)) {
        Stage |= RS_CI_STAGE_QUERY;
        g_CiCleanStatus = (LONG)(Stage | (g_CiHits << 8));
        return Status;
    }
    if (Options & RS_CI_OPTION_TESTSIGN) {
        g_CiCleanStatus = (LONG)(Stage | (g_CiHits << 8));
        return (NTSTATUS)g_CiCleanStatus;
    }

    InterlockedExchange(&g_CiActive, 1);
    g_CiCleanStatus = (LONG)Options;
    return Status;
}

/* Puts every byte back: the swept dwords in reverse order, then the two code
 * immediates.  Idempotent and safe to call when nothing was applied. */
NTSTATUS RsCiRestore(VOID)
{
    ULONG Index;

    if (KeGetCurrentIrql() > PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;

    if (g_CiBase) {
        for (Index = g_CiHits; Index > 0; --Index) {
            ULONG_PTR Address = g_CiTable[Index - 1].Address;
            UCHAR Bytes[sizeof(ULONG)];
            ULONG_PTR Cr0;

            RtlCopyMemory(Bytes, &g_CiTable[Index - 1].Old, sizeof(Bytes));
            RsCiWpOff(&Cr0);
            RtlCopyMemory((PVOID)Address, Bytes, sizeof(Bytes));
            RsCiWpOn(Cr0);
        }
        if (g_CiPatched & 1UL)
            RsCiStoreValue(RS_CI_PATCH_ONE + RS_CI_PATCH_SKIP, 0x206);
        if (g_CiPatched & 2UL)
            RsCiStoreValue(RS_CI_PATCH_TWO + RS_CI_PATCH_SKIP, 0x206);
    }

    RtlZeroMemory(g_CiTable, sizeof(g_CiTable));
    g_CiHits = 0;
    g_CiPatched = 0;
    g_CiCleanStatus = 0;
    InterlockedExchange(&g_CiActive, 0);
    return STATUS_SUCCESS;
}

ULONG RsCiHitCount(VOID)
{
    return g_CiHits;
}