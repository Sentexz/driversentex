/* disk.c - rewriting what a storage device says about itself.
 *
 * Lesson: the serial, model and firmware revision are not read from the
 * registry. They arrive in the reply to IOCTL_STORAGE_QUERY_PROPERTY as
 * offsets inside a STORAGE_DEVICE_DESCRIPTOR. The only way to change them is to
 * attach a filter on top of the disk device and rewrite those fields in the
 * completion routine, before the caller sees the buffer.
 *
 * The rewrite never grows a field past its own terminator, so a shorter
 * replacement leaves no stale tail and a longer one cannot corrupt the next
 * field.
 */
#include "rs_internal.h"

typedef struct _RS_FILTER {
    PDEVICE_OBJECT Lower;
    ULONG Index;
    volatile LONG Removing;
    KSPIN_LOCK SerialLock;
    EX_RUNDOWN_REF Rundown;
    CHAR Serial[RS_SERIAL_CAP];
    CHAR Model[RS_MODEL_CAP];
    CHAR Revision[RS_REVISION_CAP];
} RS_FILTER, *PRS_FILTER;

typedef struct _RS_DISK_CONTEXT {
    PRS_FILTER Filter;
    PVOID Buffer;
    ULONG Length;
} RS_DISK_CONTEXT, *PRS_DISK_CONTEXT;

static VOID RsLockFilters(VOID)
{
    KeWaitForSingleObject(&g_FilterMutex, Executive, KernelMode, FALSE, NULL);
}

static VOID RsUnlockFilters(VOID)
{
    KeReleaseMutex(&g_FilterMutex, FALSE);
}

static ULONG RsSerialLength(const char* Text, ULONG Capacity)
{
    ULONG Length = 0;
    while (Length < Capacity && Text[Length])
        ++Length;
    return Length;
}

static NTSTATUS RsCompleteFilterError(PIRP Irp, NTSTATUS Status)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

ULONG RsActiveSerialCount(VOID)
{
    ULONG Index;
    ULONG Count = 0;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return 0;
    RsLockFilters();
    for (Index = 0; Index < RS_MAX_DISKS; ++Index) {
        if (g_Filters[Index]) {
            PRS_FILTER Filter = (PRS_FILTER)g_Filters[Index]->DeviceExtension;
            KIRQL Irql;
            KeAcquireSpinLock(&Filter->SerialLock, &Irql);
            if (Filter->Serial[0])
                ++Count;
            KeReleaseSpinLock(&Filter->SerialLock, Irql);
        }
    }
    RsUnlockFilters();
    return Count;
}

static BOOLEAN RsSerialActive(PRS_FILTER Filter)
{
    KIRQL Irql;
    BOOLEAN Active;
    KeAcquireSpinLock(&Filter->SerialLock, &Irql);
    Active = Filter->Serial[0] != 0 || Filter->Model[0] != 0 ||
        Filter->Revision[0] != 0;
    KeReleaseSpinLock(&Filter->SerialLock, Irql);
    return Active;
}

/* Every dispatch holds a rundown reference while it reads Lower and enters the
 * lower driver. Teardown waits for these references before deleting the filter
 * extension or detaching the cached lower device. */
NTSTATUS RsDiskPass(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_FILTER Filter = (PRS_FILTER)Device->DeviceExtension;
    PDEVICE_OBJECT Lower;
    NTSTATUS Status;

    if (!Filter)
        return RsCompleteFilterError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsCompleteFilterError(Irp, STATUS_DELETE_PENDING);

    Lower = Filter->Lower;
    if (!Lower) {
        Status = RsCompleteFilterError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    } else {
        IoSkipCurrentIrpStackLocation(Irp);
        Status = IoCallDriver(Lower, Irp);
    }
    ExReleaseRundownProtection(&Filter->Rundown);
    return Status;
}

/* Copies Replacement over the descriptor field at Offset, never past the field's
 * own terminator, so a shorter replacement leaves no stale tail. */
static VOID RsReplaceField(PVOID Buffer, ULONG Limit, ULONG Offset,
    const CHAR* Replacement, ULONG ReplacementLength)
{
    PCHAR Destination;
    ULONG Available;
    ULONG Original = 0;
    ULONG Copy;

    if (!ReplacementLength || Offset < sizeof(STORAGE_DEVICE_DESCRIPTOR) ||
        Offset >= Limit)
        return;
    Destination = (PCHAR)Buffer + Offset;
    Available = Limit - Offset;
    while (Original < Available && Destination[Original])
        ++Original;
    Copy = ReplacementLength < Original ? ReplacementLength : Original;
    if (!Copy)
        return;
    RtlCopyMemory(Destination, Replacement, Copy);
    if (Copy < Original)
        Destination[Copy] = 0;
}

static NTSTATUS RsDiskComplete(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    PRS_DISK_CONTEXT Ctx = (PRS_DISK_CONTEXT)Context;
    CHAR Replacement[RS_SERIAL_CAP];
    CHAR Model[RS_MODEL_CAP];
    CHAR Revision[RS_REVISION_CAP];
    ULONG ReplacementLength = 0;
    ULONG ModelLength = 0;
    ULONG RevisionLength = 0;
    KIRQL Irql;

    UNREFERENCED_PARAMETER(Device);
    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    if (Ctx && Ctx->Buffer && NT_SUCCESS(Irp->IoStatus.Status) &&
        Irp->IoStatus.Information >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        PSTORAGE_DEVICE_DESCRIPTOR Desc =
            (PSTORAGE_DEVICE_DESCRIPTOR)Ctx->Buffer;
        ULONG Limit = Ctx->Length;

        if ((ULONG_PTR)Irp->IoStatus.Information < Limit)
            Limit = (ULONG)Irp->IoStatus.Information;
        if (Desc->Size < sizeof(STORAGE_DEVICE_DESCRIPTOR))
            Limit = 0;
        else if (Desc->Size < Limit)
            Limit = Desc->Size;

        RtlZeroMemory(Replacement, sizeof(Replacement));
        KeAcquireSpinLock(&Ctx->Filter->SerialLock, &Irql);
        ReplacementLength = RsSerialLength(Ctx->Filter->Serial,
            RS_SERIAL_CAP);
        if (ReplacementLength)
            RtlCopyMemory(Replacement, Ctx->Filter->Serial, ReplacementLength);
        RtlZeroMemory(Model, sizeof(Model));
        ModelLength = RsSerialLength(Ctx->Filter->Model, RS_MODEL_CAP);
        if (ModelLength)
            RtlCopyMemory(Model, Ctx->Filter->Model, ModelLength);
        RtlZeroMemory(Revision, sizeof(Revision));
        RevisionLength = RsSerialLength(Ctx->Filter->Revision, RS_REVISION_CAP);
        if (RevisionLength)
            RtlCopyMemory(Revision, Ctx->Filter->Revision, RevisionLength);
        KeReleaseSpinLock(&Ctx->Filter->SerialLock, Irql);

        RsReplaceField(Ctx->Buffer, Limit, Desc->SerialNumberOffset,
            Replacement, ReplacementLength);
        RsReplaceField(Ctx->Buffer, Limit, Desc->ProductIdOffset, Model,
            ModelLength);
        RsReplaceField(Ctx->Buffer, Limit, Desc->ProductRevisionOffset,
            Revision, RevisionLength);
    }

    if (Ctx) {
        PRS_FILTER Filter = Ctx->Filter;
        ExFreePoolWithTag(Ctx, RT_POOL_TAG_B);
        ExReleaseRundownProtection(&Filter->Rundown);
        if (InterlockedDecrement(&g_PendingQueries) == 0)
            KeSetEvent(&g_QueriesDrained, IO_NO_INCREMENT, FALSE);
    }
    return STATUS_SUCCESS;
}

NTSTATUS RsDiskControl(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_FILTER Filter = (PRS_FILTER)Device->DeviceExtension;
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PSTORAGE_PROPERTY_QUERY Query;
    PDEVICE_OBJECT Lower;
    NTSTATUS Status;

    if (!Filter)
        return RsCompleteFilterError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsCompleteFilterError(Irp, STATUS_DELETE_PENDING);

    Lower = Filter->Lower;
    Query = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
    if (Lower && !Filter->Removing && !g_Closed &&
        Stack->Parameters.DeviceIoControl.IoControlCode ==
            IOCTL_STORAGE_QUERY_PROPERTY &&
        Stack->Parameters.DeviceIoControl.OutputBufferLength >=
            sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
        Query && Query->PropertyId == StorageDeviceProperty &&
        Query->QueryType == PropertyStandardQuery && RsSerialActive(Filter)) {
        PRS_DISK_CONTEXT Ctx = (PRS_DISK_CONTEXT)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, sizeof(RS_DISK_CONTEXT), RT_POOL_TAG_B);
        if (Ctx) {
            Ctx->Filter = Filter;
            Ctx->Buffer = Irp->AssociatedIrp.SystemBuffer;
            Ctx->Length = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            if (InterlockedIncrement(&g_PendingQueries) == 1)
                KeClearEvent(&g_QueriesDrained);
            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, RsDiskComplete, Ctx, TRUE, TRUE, TRUE);
            /* The completion routine now owns this dispatch's rundown reference. */
            return IoCallDriver(Lower, Irp);
        }
    }

    if (!Lower) {
        Status = RsCompleteFilterError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    } else {
        IoSkipCurrentIrpStackLocation(Irp);
        Status = IoCallDriver(Lower, Irp);
    }
    ExReleaseRundownProtection(&Filter->Rundown);
    return Status;
}

NTSTATUS RsDiskPnp(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_FILTER Filter = (PRS_FILTER)Device->DeviceExtension;
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT Lower;
    NTSTATUS Status;
    BOOLEAN Cleanup = FALSE;

    if (!Filter || Stack->MinorFunction != IRP_MN_REMOVE_DEVICE)
        return RsDiskPass(Device, Irp);
    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsCompleteFilterError(Irp, STATUS_DELETE_PENDING);

    Lower = Filter->Lower;
    Filter->Removing = 1;
    if (!Lower) {
        Status = RsCompleteFilterError(Irp, STATUS_NO_SUCH_DEVICE);
    } else {
        IoSkipCurrentIrpStackLocation(Irp);
        Status = IoCallDriver(Lower, Irp);
    }
    /* Establish the sole teardown owner before either PNP or shutdown waits.
     * Our dispatch reference keeps the extension alive through this decision. */
    RsLockFilters();
    if (g_Filters[Filter->Index] == Device) {
        g_Filters[Filter->Index] = NULL;
        if (g_FilterCount)
            --g_FilterCount;
        Filter->Lower = NULL;
        Cleanup = TRUE;
    }
    RsUnlockFilters();
    ExReleaseRundownProtection(&Filter->Rundown);

    if (!Cleanup) {
        /* Shutdown owns teardown. Do not dereference Filter after releasing
         * our reference: shutdown may now delete it at any time. */
        return Status;
    }

    ExWaitForRundownProtectionRelease(&Filter->Rundown);
    if (Lower)
        IoDetachDevice(Lower);
    IoDeleteDevice(Device);
    return Status;
}

NTSTATUS RsAttachDisk(ULONG Index)
{
    WCHAR Name[64];
    UNICODE_STRING ObjectName;
    PFILE_OBJECT FileObject = NULL;
    PDEVICE_OBJECT Target = NULL;
    PDEVICE_OBJECT Device = NULL;
    PRS_FILTER Filter;
    NTSTATUS Status;

    if (Index >= RS_MAX_DISKS || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_PARAMETER;

    RsLockFilters();
    if (g_Filters[Index]) {
        RsUnlockFilters();
        return STATUS_SUCCESS;
    }

    RtlStringCchPrintfW(Name, RTL_NUMBER_OF(Name),
        L"\\??\\PhysicalDrive%lu", Index);
    RtlInitUnicodeString(&ObjectName, Name);
    Status = IoGetDeviceObjectPointer(&ObjectName, FILE_READ_ATTRIBUTES,
        &FileObject, &Target);
    if (!NT_SUCCESS(Status)) {
        ++g_AttachFailures;
        RsUnlockFilters();
        return Status;
    }

    Status = IoCreateDevice(g_DriverObject, sizeof(RS_FILTER), NULL,
        Target->DeviceType, Target->Characteristics | FILE_DEVICE_SECURE_OPEN,
        FALSE, &Device);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(FileObject);
        ++g_AttachFailures;
        RsUnlockFilters();
        return Status;
    }

    Filter = (PRS_FILTER)Device->DeviceExtension;
    RtlZeroMemory(Filter, sizeof(*Filter));
    Filter->Index = Index;
    KeInitializeSpinLock(&Filter->SerialLock);
    ExInitializeRundownProtection(&Filter->Rundown);
    Device->Flags |= Target->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO |
        DO_POWER_PAGABLE);
    Device->AlignmentRequirement = Target->AlignmentRequirement;
    Device->StackSize = Target->StackSize + 1;

    Filter->Lower = IoAttachDeviceToDeviceStack(Device, Target);
    ObDereferenceObject(FileObject);
    if (!Filter->Lower) {
        ++g_AttachFailures;
        RsUnlockFilters();
        IoDeleteDevice(Device);
        return STATUS_NO_SUCH_DEVICE;
    }

    g_Filters[Index] = Device;
    ++g_FilterCount;
    Device->Flags &= ~DO_DEVICE_INITIALIZING;
    RsUnlockFilters();
    return STATUS_SUCCESS;
}

NTSTATUS RsHandleSerial(PVOID Buffer, ULONG InputLength)
{
    PRS_SERIAL_REQUEST Request = (PRS_SERIAL_REQUEST)Buffer;
    CHAR Serial[RS_SERIAL_CAP];
    ULONG Index;
    ULONG Length;
    NTSTATUS Status;
    PRS_FILTER Filter;

    if (InputLength < sizeof(RS_SERIAL_REQUEST) ||
        Request->Disk >= RS_MAX_DISKS ||
        KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(Serial, sizeof(Serial));
    for (Index = 0; Index < RS_SERIAL_CAP - 1 && Request->Serial[Index]; ++Index) {
        CHAR Value = Request->Serial[Index];
        if (Value < 0x20 || Value > 0x7E)
            return STATUS_INVALID_PARAMETER;
        /* Generated values are uppercase, but originals must restore exactly. */
        Serial[Index] = Value;
    }
    Length = Index;

    if (!Length) {
        RsLockFilters();
        if (g_Filters[Request->Disk]) {
            KIRQL Irql;
            Filter = (PRS_FILTER)g_Filters[Request->Disk]->DeviceExtension;
            KeAcquireSpinLock(&Filter->SerialLock, &Irql);
            RtlZeroMemory(Filter->Serial, sizeof(Filter->Serial));
            RtlZeroMemory(Filter->Model, sizeof(Filter->Model));
            RtlZeroMemory(Filter->Revision, sizeof(Filter->Revision));
            KeReleaseSpinLock(&Filter->SerialLock, Irql);
        }
        RsUnlockFilters();
        return STATUS_SUCCESS;
    }

    RsLockFilters();
    if (!g_Filters[Request->Disk]) {
        RsUnlockFilters();
        Status = RsAttachDisk(Request->Disk);
        if (!NT_SUCCESS(Status))
            return Status;
        RsLockFilters();
    }
    if (!g_Filters[Request->Disk]) {
        RsUnlockFilters();
        return STATUS_NO_SUCH_DEVICE;
    }
    Filter = (PRS_FILTER)g_Filters[Request->Disk]->DeviceExtension;
    {
        KIRQL Irql;
        KeAcquireSpinLock(&Filter->SerialLock, &Irql);
        RtlZeroMemory(Filter->Serial, sizeof(Filter->Serial));
        RtlCopyMemory(Filter->Serial, Serial, Length);
        RtlZeroMemory(Filter->Model, sizeof(Filter->Model));
        RtlZeroMemory(Filter->Revision, sizeof(Filter->Revision));
        {
            ULONG Copy;
            for (Copy = 0; Copy < RS_MODEL_CAP - 1 && Request->Model[Copy] &&
                    Request->Model[Copy] >= 0x20 &&
                    Request->Model[Copy] <= 0x7E; ++Copy)
                Filter->Model[Copy] = Request->Model[Copy];
            for (Copy = 0; Copy < RS_REVISION_CAP - 1 &&
                    Request->Revision[Copy] &&
                    Request->Revision[Copy] >= 0x20 &&
                    Request->Revision[Copy] <= 0x7E; ++Copy)
                Filter->Revision[Copy] = Request->Revision[Copy];
        }
        KeReleaseSpinLock(&Filter->SerialLock, Irql);
    }
    RsUnlockFilters();
    return STATUS_SUCCESS;
}

NTSTATUS RsDetachAll(VOID)
{
    ULONG Index;
    ULONG Tries;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;

    for (Tries = 0; Tries < 500 && g_PendingQueries; ++Tries) {
        LARGE_INTEGER Delay;
        Delay.QuadPart = -10 * 10000LL;
        KeDelayExecutionThread(KernelMode, FALSE, &Delay);
    }
    if (g_PendingQueries)
        return STATUS_DEVICE_BUSY;

    for (Index = 0; Index < RS_MAX_DISKS; ++Index) {
        PDEVICE_OBJECT Device;
        PRS_FILTER Filter;
        PDEVICE_OBJECT Lower;

        RsLockFilters();
        Device = g_Filters[Index];
        Filter = Device ? (PRS_FILTER)Device->DeviceExtension : NULL;
        Lower = Filter ? Filter->Lower : NULL;
        if (Filter) {
            Filter->Removing = 1;
            Filter->Lower = NULL;
            g_Filters[Index] = NULL;
            if (g_FilterCount)
                --g_FilterCount;
        }
        RsUnlockFilters();

        if (Filter) {
            /* Wait outside the lock and delete at PASSIVE_LEVEL. */
            ExWaitForRundownProtectionRelease(&Filter->Rundown);
            if (Lower)
                IoDetachDevice(Lower);
            IoDeleteDevice(Device);
        }
    }
    return STATUS_SUCCESS;
}
