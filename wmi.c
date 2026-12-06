/* wmi.c - response-path filtering for mssmbios raw firmware-table queries. */
#include "rs_internal.h"

#define RS_WMI_MAGIC 0x52574D49UL
#define RS_WMI_MAX_DEVICES 8

typedef struct _RS_WMI_FILTER {
    ULONG Magic;
    PDEVICE_OBJECT Lower;
    ULONG Index;
    volatile LONG Removing;
    EX_RUNDOWN_REF Rundown;
} RS_WMI_FILTER, *PRS_WMI_FILTER;

typedef struct _RS_WMI_CONTEXT {
    PRS_WMI_FILTER Filter;
    PVOID Buffer;
    ULONG Length;
    RS_SMBIOS_REQUEST Request;
    RS_SMB_SCAN Scan;
} RS_WMI_CONTEXT, *PRS_WMI_CONTEXT;

static PDEVICE_OBJECT g_WmiDevices[RS_WMI_MAX_DEVICES];
static ULONG g_WmiCount = 0;
static KMUTEX g_WmiMutex;
static KSPIN_LOCK g_WmiRequestLock;
static RS_SMBIOS_REQUEST g_WmiRequest;
static volatile LONG g_WmiReady = 0;

static VOID RsWmiLock(VOID)
{
    KeWaitForSingleObject(&g_WmiMutex, Executive, KernelMode, FALSE, NULL);
}

static VOID RsWmiUnlock(VOID)
{
    KeReleaseMutex(&g_WmiMutex, FALSE);
}

BOOLEAN RsWmiIsFilter(PDEVICE_OBJECT Device)
{
    PRS_WMI_FILTER Filter;
    if (!Device)
        return FALSE;
    Filter = (PRS_WMI_FILTER)Device->DeviceExtension;
    return Filter && Filter->Magic == RS_WMI_MAGIC;
}

ULONG RsWmiActive(VOID)
{
    return g_WmiReady && g_WmiCount ? 1 : 0;
}

VOID RsWmiConfigure(const RS_SMBIOS_REQUEST* Request)
{
    KIRQL Irql;
    KeAcquireSpinLock(&g_WmiRequestLock, &Irql);
    RtlCopyMemory(&g_WmiRequest, Request, sizeof(g_WmiRequest));
    g_WmiReady = Request->TablePrefixLength != 0;
    KeReleaseSpinLock(&g_WmiRequestLock, Irql);
}

static NTSTATUS RsWmiError(PIRP Irp, NTSTATUS Status)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS RsWmiPass(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_WMI_FILTER Filter = (PRS_WMI_FILTER)Device->DeviceExtension;
    PDEVICE_OBJECT Lower;
    NTSTATUS Status;

    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsWmiError(Irp, STATUS_DELETE_PENDING);
    Lower = Filter->Lower;
    if (!Lower) {
        Status = RsWmiError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    } else {
        IoSkipCurrentIrpStackLocation(Irp);
        Status = IoCallDriver(Lower, Irp);
    }
    ExReleaseRundownProtection(&Filter->Rundown);
    return Status;
}

static VOID RsWmiReplaceBytes(PUCHAR Buffer, ULONG Length,
    const UCHAR* Current, const UCHAR* Replacement, SIZE_T Size)
{
    ULONG Offset;
    if (Size == 0 || Length < Size)
        return;
    for (Offset = 0; Offset + Size <= Length; ++Offset) {
        if (RtlCompareMemory(Buffer + Offset, Current, Size) == Size) {
            RtlCopyMemory(Buffer + Offset, Replacement, Size);
            Offset += (ULONG)Size - 1;
        }
    }
}

static VOID RsWmiPatchIdentity(PRS_WMI_CONTEXT Ctx)
{
    const RS_SMBIOS_PAIR* Pairs[3 + RS_BIOS_FIELD_COUNT];
    ULONG Count = 0;
    ULONG Index;

    if (!Ctx || !Ctx->Buffer || !Ctx->Length)
        return;
    Pairs[Count++] = &Ctx->Request.System;
    Pairs[Count++] = &Ctx->Request.Board;
    Pairs[Count++] = &Ctx->Request.Chassis;
    for (Index = 0; Index < RS_BIOS_FIELD_COUNT; ++Index)
        Pairs[Count++] = &Ctx->Request.Identity[Index];

    for (Index = 0; Index < Count; ++Index) {
        const RS_SMBIOS_PAIR* Pair = Pairs[Index];
        SIZE_T Size;
        WCHAR Current[RS_SERIAL_CAP];
        WCHAR Replacement[RS_SERIAL_CAP];
        ULONG Char;
        if (!Pair->Current[0] || !Pair->Replacement[0])
            continue;
        Size = strlen(Pair->Current);
        if (Size != strlen(Pair->Replacement))
            continue;
        RsWmiReplaceBytes((PUCHAR)Ctx->Buffer, Ctx->Length,
            (const UCHAR*)Pair->Current,
            (const UCHAR*)Pair->Replacement, Size);
        for (Char = 0; Char <= Size; ++Char) {
            Current[Char] = (WCHAR)(UCHAR)Pair->Current[Char];
            Replacement[Char] = (WCHAR)(UCHAR)Pair->Replacement[Char];
        }
        RsWmiReplaceBytes((PUCHAR)Ctx->Buffer, Ctx->Length,
            (const UCHAR*)Current, (const UCHAR*)Replacement,
            (Size + 1) * sizeof(WCHAR));
    }

    if (Ctx->Request.SystemUuidCurrent[0] ||
        Ctx->Request.SystemUuidCurrent[1] ||
        Ctx->Request.SystemUuidCurrent[2] ||
        Ctx->Request.SystemUuidCurrent[3]) {
        RsWmiReplaceBytes((PUCHAR)Ctx->Buffer, Ctx->Length,
            Ctx->Request.SystemUuidCurrent,
            Ctx->Request.SystemUuidReplacement, 16);
    }
}

static NTSTATUS RsWmiComplete(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    PRS_WMI_CONTEXT Ctx = (PRS_WMI_CONTEXT)Context;
    NTSTATUS WriteStatus = STATUS_SUCCESS;
    ULONG FoundMask = 0;
    ULONG AppliedMask = 0;
    ULONG Offset;

    UNREFERENCED_PARAMETER(Device);
    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    if (Ctx && NT_SUCCESS(Irp->IoStatus.Status) && Ctx->Buffer) {
        RsWmiPatchIdentity(Ctx);
        for (Offset = 0; Offset + Ctx->Request.TablePrefixLength <= Ctx->Length;
             ++Offset) {
            if (*(ULONG*)((PUCHAR)Ctx->Buffer + Offset) !=
                *(ULONG*)Ctx->Request.TablePrefix)
                continue;
            if (RtlCompareMemory((PUCHAR)Ctx->Buffer + Offset,
                    Ctx->Request.TablePrefix,
                    Ctx->Request.TablePrefixLength) !=
                Ctx->Request.TablePrefixLength)
                continue;
            RsTryCandidate((ULONG_PTR)Ctx->Buffer + Offset,
                &Ctx->Request, &Ctx->Scan, &FoundMask, &AppliedMask,
                &WriteStatus);
            if (WriteStatus != STATUS_SUCCESS)
                break;
        }
    }

    if (Ctx) {
        PRS_WMI_FILTER Filter = Ctx->Filter;
        if (Ctx->Scan.Work)
            ExFreePoolWithTag(Ctx->Scan.Work, RT_POOL_TAG_A);
        if (Ctx->Scan.Original)
            ExFreePoolWithTag(Ctx->Scan.Original, RT_POOL_TAG_A);
        ExFreePoolWithTag(Ctx, RT_POOL_TAG_B);
        ExReleaseRundownProtection(&Filter->Rundown);
    }
    return STATUS_SUCCESS;
}

NTSTATUS RsWmiDispatch(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_WMI_FILTER Filter = (PRS_WMI_FILTER)Device->DeviceExtension;
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT Lower;
    PVOID Buffer;
    ULONG Length;

    if (Stack->MajorFunction == IRP_MJ_PNP &&
        Stack->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        NTSTATUS Status;
        BOOLEAN Cleanup = FALSE;

        if (!ExAcquireRundownProtection(&Filter->Rundown))
            return RsWmiError(Irp, STATUS_DELETE_PENDING);
        Lower = Filter->Lower;
        Filter->Removing = 1;
        if (!Lower) {
            Status = RsWmiError(Irp, STATUS_NO_SUCH_DEVICE);
        } else {
            IoSkipCurrentIrpStackLocation(Irp);
            Status = IoCallDriver(Lower, Irp);
        }

        RsWmiLock();
        if (g_WmiDevices[Filter->Index] == Device) {
            g_WmiDevices[Filter->Index] = NULL;
            if (g_WmiCount)
                --g_WmiCount;
            Filter->Lower = NULL;
            Cleanup = TRUE;
        }
        RsWmiUnlock();
        ExReleaseRundownProtection(&Filter->Rundown);
        if (!Cleanup)
            return Status;
        ExWaitForRundownProtectionRelease(&Filter->Rundown);
        if (Lower)
            IoDetachDevice(Lower);
        IoDeleteDevice(Device);
        return Status;
    }

    if (Stack->MajorFunction != IRP_MJ_SYSTEM_CONTROL || !g_WmiReady)
        return RsWmiPass(Device, Irp);

    Buffer = Stack->Parameters.WMI.Buffer;
    Length = Stack->Parameters.WMI.BufferSize;
    if (!Buffer || Length < g_WmiRequest.TablePrefixLength)
        return RsWmiPass(Device, Irp);

    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsWmiError(Irp, STATUS_DELETE_PENDING);
    Lower = Filter->Lower;
    if (!Lower) {
        ExReleaseRundownProtection(&Filter->Rundown);
        return RsWmiError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    }

    {
        PRS_WMI_CONTEXT Ctx = (PRS_WMI_CONTEXT)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, sizeof(RS_WMI_CONTEXT), RT_POOL_TAG_B);
        if (!Ctx) {
            ExReleaseRundownProtection(&Filter->Rundown);
            return RsWmiPass(Device, Irp);
        }
        RtlZeroMemory(Ctx, sizeof(*Ctx));
        Ctx->Filter = Filter;
        Ctx->Buffer = Buffer;
        Ctx->Length = Length;
        RtlCopyMemory(&Ctx->Request, &g_WmiRequest, sizeof(Ctx->Request));
        Ctx->Scan.Work = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            RS_BUFFER_SIZE, RT_POOL_TAG_A);
        Ctx->Scan.Original = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
            RS_BUFFER_SIZE, RT_POOL_TAG_A);
        if (!Ctx->Scan.Work || !Ctx->Scan.Original) {
            if (Ctx->Scan.Work) ExFreePoolWithTag(Ctx->Scan.Work, RT_POOL_TAG_A);
            if (Ctx->Scan.Original) ExFreePoolWithTag(Ctx->Scan.Original, RT_POOL_TAG_A);
            ExFreePoolWithTag(Ctx, RT_POOL_TAG_B);
            ExReleaseRundownProtection(&Filter->Rundown);
            return RsWmiPass(Device, Irp);
        }

        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, RsWmiComplete, Ctx, TRUE, TRUE, TRUE);
        return IoCallDriver(Lower, Irp);
    }
}

NTSTATUS RsWmiAttach(VOID)
{
    static const WCHAR DriverName[] = L"\\Driver\\mssmbios";
    UNICODE_STRING Name;
    POBJECT_TYPE DriverType;
    PDRIVER_OBJECT SmbiosDriver = NULL;
    PDEVICE_OBJECT Device = NULL;
    PDEVICE_OBJECT Current;
    NTSTATUS Status;

    if (g_WmiCount)
        return STATUS_SUCCESS;
    KeInitializeMutex(&g_WmiMutex, 0);
    KeInitializeSpinLock(&g_WmiRequestLock);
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

    for (Current = Device; Current && g_WmiCount < RS_WMI_MAX_DEVICES;) {
        PDEVICE_OBJECT Next = NULL;
        PDEVICE_OBJECT FilterDevice = NULL;
        PRS_WMI_FILTER Filter;

        if (!NT_SUCCESS(RsCopyKernel(&Next,
                (ULONG_PTR)Current + FIELD_OFFSET(DEVICE_OBJECT, NextDevice),
                sizeof(Next), 0)))
            break;
        Status = IoCreateDevice(g_DriverObject, sizeof(RS_WMI_FILTER), NULL,
            Current->DeviceType, Current->Characteristics | FILE_DEVICE_SECURE_OPEN,
            FALSE, &FilterDevice);
        if (!NT_SUCCESS(Status))
            break;
        Filter = (PRS_WMI_FILTER)FilterDevice->DeviceExtension;
        RtlZeroMemory(Filter, sizeof(*Filter));
        Filter->Magic = RS_WMI_MAGIC;
        Filter->Index = g_WmiCount;
        ExInitializeRundownProtection(&Filter->Rundown);
        FilterDevice->Flags |= Current->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO |
            DO_POWER_PAGABLE);
        FilterDevice->AlignmentRequirement = Current->AlignmentRequirement;
        FilterDevice->StackSize = Current->StackSize + 1;
        Filter->Lower = IoAttachDeviceToDeviceStack(FilterDevice, Current);
        if (!Filter->Lower) {
            IoDeleteDevice(FilterDevice);
            break;
        }
        g_WmiDevices[g_WmiCount++] = FilterDevice;
        FilterDevice->Flags &= ~DO_DEVICE_INITIALIZING;
        Current = Next;
    }

    ObfDereferenceObject(SmbiosDriver);
    return g_WmiCount ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

VOID RsWmiDetach(VOID)
{
    ULONG Index;
    for (Index = 0; Index < RS_WMI_MAX_DEVICES; ++Index) {
        PDEVICE_OBJECT Device;
        PRS_WMI_FILTER Filter;
        PDEVICE_OBJECT Lower;

        RsWmiLock();
        Device = g_WmiDevices[Index];
        Filter = Device ? (PRS_WMI_FILTER)Device->DeviceExtension : NULL;
        Lower = Filter ? Filter->Lower : NULL;
        if (Filter) {
            Filter->Removing = 1;
            Filter->Lower = NULL;
            g_WmiDevices[Index] = NULL;
            if (g_WmiCount)
                --g_WmiCount;
        }
        RsWmiUnlock();
        if (Filter) {
            ExWaitForRundownProtectionRelease(&Filter->Rundown);
            if (Lower)
                IoDetachDevice(Lower);
            IoDeleteDevice(Device);
        }
    }
    g_WmiReady = 0;
}
