/* firmware.c - wrapping the registered RSMB provider.
 *
 * Lesson: GetSystemFirmwareTable('RSMB') is answered by a provider registered at
 * boot. Replacing that provider's handler lets a caller receive the table we
 * want without touching every consumer. The handler is located by following the
 * exported wrapper into ntoskrnl and reading the provider list head, never by
 * dereferencing a guessed call target.
 */
#include "rs_internal.h"

#define RS_FW_PROVIDER_LIST_LINK 0x18
#define RS_FW_SIGNATURE_SMBIOS 0x52534D42UL /* RSMB */

static PFNFTH g_OriginalFirmwareHandler = NULL;
static BOOLEAN g_FirmwareHooked = FALSE;
static RS_SMBIOS_REQUEST g_FirmwareRequest;
static volatile LONG g_FirmwareRequestReady = 0;

static ULONG_PTR RsFindProviderListHead(VOID)
{
    ULONG_PTR CodeAddress = (ULONG_PTR)ExGetSystemFirmwareTable;
    UCHAR Code[0x200];
    ULONG Index;

    /* The exported wrapper calls ExpGetSystemFirmwareTableInformation. Find
     * that call by its distinctive prologue, then read the provider-list
     * pointer from its bounded first page. Never dereference a computed call
     * target directly: an E8 byte can be data inside another instruction. */
    if (!NT_SUCCESS(RsCopyKernel(Code, CodeAddress, sizeof(Code), 0)))
        return 0;
    for (Index = 0; Index + 5 <= sizeof(Code); ++Index) {
        LONG Relative;
        ULONG_PTR Target;
        UCHAR TargetCode[0x100];
        ULONG Inner;

        if (Code[Index] != 0xE8)
            continue;
        Relative = *(LONG*)(Code + Index + 1);
        Target = CodeAddress + Index + 5 + Relative;
        if (!NT_SUCCESS(RsCopyKernel(TargetCode, Target,
                sizeof(TargetCode), 0)))
            continue;
        if (TargetCode[0] != 0x48 || TargetCode[1] != 0x89 ||
            TargetCode[2] != 0x5C || TargetCode[3] != 0x24 ||
            TargetCode[4] != 0x20)
            continue;
        for (Inner = 0; Inner + 7 <= sizeof(TargetCode); ++Inner) {
            if (TargetCode[Inner] == 0x48 && TargetCode[Inner + 1] == 0x8B &&
                TargetCode[Inner + 2] == 0x0D) {
                LONG Displacement = *(LONG*)(TargetCode + Inner + 3);
                return Target + Inner + 7 + Displacement;
            }
        }
    }
    return 0;
}

static PSYSTEM_FIRMWARE_TABLE_HANDLER RsFindSmbiosProvider(ULONG_PTR HeadAddress)
{
    PLIST_ENTRY Head = (PLIST_ENTRY)HeadAddress;
    PLIST_ENTRY Link;
    ULONG Depth = 0;

    if (!HeadAddress ||
        !NT_SUCCESS(RsCopyKernel(&Link, HeadAddress, sizeof(Link), 0)))
        return NULL;
    while (Link && Link != Head && Depth++ < 64) {
        PSYSTEM_FIRMWARE_TABLE_HANDLER Entry =
            (PSYSTEM_FIRMWARE_TABLE_HANDLER)((PUCHAR)Link - RS_FW_PROVIDER_LIST_LINK);
        ULONG Signature = 0;
        if (!NT_SUCCESS(RsCopyKernel(&Signature, (ULONG_PTR)Entry,
                sizeof(Signature), 0)))
            return NULL;
        if (Signature == RS_FW_SIGNATURE_SMBIOS)
            return Entry;
        if (!NT_SUCCESS(RsCopyKernel(&Link, (ULONG_PTR)Link,
                sizeof(Link), 0)))
            return NULL;
    }
    return NULL;
}

static NTSTATUS __cdecl RsFirmwareHandler(
    PSYSTEM_FIRMWARE_TABLE_INFORMATION Info)
{
    NTSTATUS Status;
    NTSTATUS WriteStatus = STATUS_SUCCESS;
    ULONG FoundMask = 0;
    ULONG AppliedMask = 0;
    ULONG Offset;
    RS_SMB_SCAN Scan;

    InterlockedIncrement((volatile LONG*)&g_FirmwareCalls);
    if (!g_OriginalFirmwareHandler)
        return STATUS_NOT_FOUND;
    Status = g_OriginalFirmwareHandler(Info);
    if (!Info)
        return Status;
    g_FirmwareBuffer = (ULONG_PTR)Info->TableBuffer;
    g_FirmwareBufferLength = Info->TableBufferLength;
    if (!NT_SUCCESS(Status) ||
        Info->ProviderSignature != RS_FW_SIGNATURE_SMBIOS ||
        !g_FirmwareRequestReady)
        return Status;

    RtlZeroMemory(&Scan, sizeof(Scan));
    Scan.Work = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        RS_BUFFER_SIZE, RT_POOL_TAG_A);
    Scan.Original = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        RS_BUFFER_SIZE, RT_POOL_TAG_A);
    if (!Scan.Work || !Scan.Original) {
        if (Scan.Work) ExFreePoolWithTag(Scan.Work, RT_POOL_TAG_A);
        if (Scan.Original) ExFreePoolWithTag(Scan.Original, RT_POOL_TAG_A);
        return Status;
    }

    for (Offset = 0; Offset + g_FirmwareRequest.TablePrefixLength <=
             Info->TableBufferLength; ++Offset) {
        if (*(ULONG*)(Info->TableBuffer + Offset) !=
            *(ULONG*)g_FirmwareRequest.TablePrefix)
            continue;
        if (RtlCompareMemory(Info->TableBuffer + Offset,
                g_FirmwareRequest.TablePrefix,
                g_FirmwareRequest.TablePrefixLength) !=
            g_FirmwareRequest.TablePrefixLength)
            continue;
        InterlockedIncrement((volatile LONG*)&g_FirmwarePrefixMatches);
        RsTryCandidate((ULONG_PTR)Info->TableBuffer + Offset,
            &g_FirmwareRequest, &Scan, &FoundMask, &AppliedMask,
            &WriteStatus);
        if (WriteStatus != STATUS_SUCCESS)
            break;
    }

    ExFreePoolWithTag(Scan.Work, RT_POOL_TAG_A);
    ExFreePoolWithTag(Scan.Original, RT_POOL_TAG_A);
    return Status;
}

VOID RsFirmwareConfigure(const RS_SMBIOS_REQUEST* Request)
{
    RtlCopyMemory(&g_FirmwareRequest, Request, sizeof(g_FirmwareRequest));
    g_FirmwareRequestReady = Request->TablePrefixLength != 0;
}

ULONG RsFirmwareActive(VOID)
{
    return g_FirmwareHooked && g_FirmwareRequestReady;
}

NTSTATUS RsFirmwareHook(VOID)
{
    PSYSTEM_FIRMWARE_TABLE_HANDLER Provider;
    PFNFTH Handler = NULL;
    PFNFTH Replacement = RsFirmwareHandler;
    ULONG_PTR HandlerAddress;
    NTSTATUS Status;

    if (g_FirmwareHooked) {
        g_FirmwareHookStatus = STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }
    Provider = RsFindSmbiosProvider(RsFindProviderListHead());
    if (!Provider) {
        g_FirmwareHookStatus = STATUS_NOT_FOUND;
        return STATUS_NOT_FOUND;
    }
    g_FirmwareProvider = (ULONG)Provider->ProviderSignature;
    HandlerAddress = (ULONG_PTR)Provider +
        FIELD_OFFSET(SYSTEM_FIRMWARE_TABLE_HANDLER, FirmwareTableHandler);
    if (!NT_SUCCESS(RsCopyKernel(&Handler, HandlerAddress,
            sizeof(Handler), 0)) || !Handler) {
        g_FirmwareHookStatus = STATUS_NOT_FOUND;
        return STATUS_NOT_FOUND;
    }
    Status = RsCopyKernel(&Replacement, HandlerAddress,
        sizeof(Replacement), 1);
    g_FirmwareHookStatus = Status;
    if (!NT_SUCCESS(Status))
        return Status;
    g_OriginalFirmwareHandler = Handler;
    g_FirmwareHooked = TRUE;
    return STATUS_SUCCESS;
}

VOID RsFirmwareUnhook(VOID)
{
    PSYSTEM_FIRMWARE_TABLE_HANDLER Provider;

    if (!g_FirmwareHooked)
        return;
    Provider = RsFindSmbiosProvider(RsFindProviderListHead());
    if (Provider) {
        ULONG_PTR HandlerAddress = (ULONG_PTR)Provider +
            FIELD_OFFSET(SYSTEM_FIRMWARE_TABLE_HANDLER, FirmwareTableHandler);
        RsCopyKernel(&g_OriginalFirmwareHandler, HandlerAddress,
            sizeof(g_OriginalFirmwareHandler), 1);
    }
    g_OriginalFirmwareHandler = NULL;
    g_FirmwareHooked = FALSE;
    g_FirmwareRequestReady = 0;
}
