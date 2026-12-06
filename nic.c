/* nic.c - the current and permanent MAC address.
 *
 * Lesson: Windows offers two paths for the MAC. Writing NetworkAddress in the
 * adapter class key changes the current address after a restart, but the
 * permanent address is answered by NDIS straight from the miniport, so a filter
 * driver never sees it. Attaching a device filter to \Device\{GUID} and
 * rewriting OID_802_3_CURRENT_ADDRESS and OID_802_3_PERMANENT_ADDRESS in the
 * completion of IOCTL_NDIS_QUERY_GLOBAL_STATS is what reaches both.
 *
 * Every other request is forwarded untouched, so the packet path is unchanged.
 * IRP_MN_REMOVE_DEVICE is handled so adapter restarts re-attach cleanly.
 */
/* nic.c - adapter device-object filter for the permanent NDIS MAC.
 *
 * IOCTL_NDIS_QUERY_GLOBAL_STATS is answered by NDIS directly from the miniport
 * and never passes through NDIS filter modules, so the intercept happens on the
 * adapter's own device object instead.  Only the two 802.3 address OIDs are
 * rewritten; every other request passes straight through untouched.
 */
#include "rs_internal.h"

#define RS_NIC_MAGIC 'CINR' /* "RNIC" */

#ifndef OID_802_3_PERMANENT_ADDRESS
#define OID_802_3_PERMANENT_ADDRESS 0x01010101UL
#endif
#ifndef OID_802_3_CURRENT_ADDRESS
#define OID_802_3_CURRENT_ADDRESS 0x01010102UL
#endif
#ifndef FILE_DEVICE_PHYSICAL_NETCARD
#define FILE_DEVICE_PHYSICAL_NETCARD 0x00000017UL
#endif
#ifndef IOCTL_NDIS_QUERY_GLOBAL_STATS
#define IOCTL_NDIS_QUERY_GLOBAL_STATS \
    CTL_CODE(FILE_DEVICE_PHYSICAL_NETCARD, 0, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#endif

typedef struct _RS_NIC_FILTER {
    ULONG Magic;
    PDEVICE_OBJECT Lower;
    EX_RUNDOWN_REF Rundown;
    KSPIN_LOCK Lock;
    UCHAR Mac[6];
    WCHAR Guid[RS_NIC_GUID_CAP];
} RS_NIC_FILTER, *PRS_NIC_FILTER;

static PDEVICE_OBJECT g_NicDevices[RS_MAX_NICS];
static KMUTEX g_NicMutex;
static BOOLEAN g_NicInitialized;
ULONG g_NicFilters = 0;
ULONG g_NicAttachFailures = 0;

static VOID RsNicLock(VOID)
{
    KeWaitForSingleObject(&g_NicMutex, Executive, KernelMode, FALSE, NULL);
}

static VOID RsNicUnlock(VOID)
{
    KeReleaseMutex(&g_NicMutex, FALSE);
}

static NTSTATUS RsNicError(PIRP Irp, NTSTATUS Status)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

BOOLEAN RsNicIsFilter(PDEVICE_OBJECT Device)
{
    PRS_NIC_FILTER Filter;
    if (!Device)
        return FALSE;
    Filter = (PRS_NIC_FILTER)Device->DeviceExtension;
    return Filter && Filter->Magic == RS_NIC_MAGIC;
}

static NTSTATUS RsNicPass(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_NIC_FILTER Filter = (PRS_NIC_FILTER)Device->DeviceExtension;
    PDEVICE_OBJECT Lower;
    NTSTATUS Status;

    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsNicError(Irp, STATUS_DELETE_PENDING);
    Lower = Filter->Lower;
    if (!Lower) {
        Status = RsNicError(Irp, STATUS_INVALID_DEVICE_REQUEST);
    } else {
        IoSkipCurrentIrpStackLocation(Irp);
        Status = IoCallDriver(Lower, Irp);
    }
    ExReleaseRundownProtection(&Filter->Rundown);
    return Status;
}

static VOID RsNicCopyMac(PRS_NIC_FILTER Filter, PVOID Destination)
{
    KIRQL Irql;
    KeAcquireSpinLock(&Filter->Lock, &Irql);
    RtlCopyMemory(Destination, Filter->Mac, 6);
    KeReleaseSpinLock(&Filter->Lock, Irql);
}

static NTSTATUS RsNicPnp(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_NIC_FILTER Filter = (PRS_NIC_FILTER)Device->DeviceExtension;
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT Lower;
    NTSTATUS Status;
    BOOLEAN Cleanup = FALSE;
    ULONG Index;

    if (!Filter || Stack->MinorFunction != IRP_MN_REMOVE_DEVICE)
        return RsNicPass(Device, Irp);
    if (!ExAcquireRundownProtection(&Filter->Rundown))
        return RsNicError(Irp, STATUS_DELETE_PENDING);

    Lower = Filter->Lower;
    if (!Lower) {
        Status = RsNicError(Irp, STATUS_NO_SUCH_DEVICE);
    } else {
        IoSkipCurrentIrpStackLocation(Irp);
        Status = IoCallDriver(Lower, Irp);
    }

    /* The adapter was stopped (disable/restart).  Release our slot so the next
     * attach creates a fresh filter for the new device object. */
    RsNicLock();
    for (Index = 0; Index < RS_MAX_NICS; ++Index) {
        if (g_NicDevices[Index] == Device) {
            g_NicDevices[Index] = NULL;
            if (g_NicFilters)
                --g_NicFilters;
            Filter->Lower = NULL;
            Cleanup = TRUE;
            break;
        }
    }
    RsNicUnlock();
    ExReleaseRundownProtection(&Filter->Rundown);

    if (!Cleanup)
        return Status;

    ExWaitForRundownProtectionRelease(&Filter->Rundown);
    if (Lower)
        IoDetachDevice(Lower);
    IoDeleteDevice(Device);
    return Status;
}

NTSTATUS RsNicDispatch(PDEVICE_OBJECT Device, PIRP Irp)
{
    PRS_NIC_FILTER Filter = (PRS_NIC_FILTER)Device->DeviceExtension;
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);

    if (!Filter || Filter->Magic != RS_NIC_MAGIC)
        return RsNicError(Irp, STATUS_INVALID_DEVICE_REQUEST);

    if (Stack->MajorFunction == IRP_MJ_PNP)
        return RsNicPnp(Device, Irp);

    if (Stack->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        Stack->Parameters.DeviceIoControl.IoControlCode ==
            IOCTL_NDIS_QUERY_GLOBAL_STATS &&
        Stack->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) &&
        Stack->Parameters.DeviceIoControl.OutputBufferLength >= 6 &&
        Irp->AssociatedIrp.SystemBuffer) {
        ULONG Oid = *(ULONG*)Irp->AssociatedIrp.SystemBuffer;

        if (Oid == OID_802_3_PERMANENT_ADDRESS ||
            Oid == OID_802_3_CURRENT_ADDRESS) {
            PVOID Out = NULL;
            if (Irp->MdlAddress)
                Out = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                    NormalPagePriority);
            else
                Out = Irp->AssociatedIrp.SystemBuffer;
            if (Out) {
                RsNicCopyMac(Filter, Out);
                Irp->IoStatus.Information = 6;
                Irp->IoStatus.Status = STATUS_SUCCESS;
                IoCompleteRequest(Irp, IO_NO_INCREMENT);
                return STATUS_SUCCESS;
            }
        }
    }

    return RsNicPass(Device, Irp);
}

static PRS_NIC_FILTER RsNicFind(const WCHAR* Guid)
{
    ULONG Index;
    for (Index = 0; Index < RS_MAX_NICS; ++Index) {
        PRS_NIC_FILTER Filter;
        if (!g_NicDevices[Index])
            continue;
        Filter = (PRS_NIC_FILTER)g_NicDevices[Index]->DeviceExtension;
        if (Filter && _wcsicmp(Filter->Guid, Guid) == 0)
            return Filter;
    }
    return NULL;
}

NTSTATUS RsNicAttach(const WCHAR* Guid, const UCHAR Mac[6])
{
    WCHAR Name[RS_NIC_GUID_CAP + 8];
    UNICODE_STRING ObjectName;
    PFILE_OBJECT FileObject = NULL;
    PDEVICE_OBJECT Target = NULL;
    PDEVICE_OBJECT Device = NULL;
    PRS_NIC_FILTER Filter;
    NTSTATUS Status;
    ULONG Index;
    ULONG Slot = RS_MAX_NICS;

    if (!Guid || !Mac || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_PARAMETER;

    RsNicLock();
    Filter = RsNicFind(Guid);
    if (Filter) {
        KIRQL Irql;
        KeAcquireSpinLock(&Filter->Lock, &Irql);
        RtlCopyMemory(Filter->Mac, Mac, 6);
        KeReleaseSpinLock(&Filter->Lock, Irql);
        RsNicUnlock();
        return STATUS_SUCCESS;
    }
    for (Index = 0; Index < RS_MAX_NICS; ++Index) {
        if (!g_NicDevices[Index]) {
            Slot = Index;
            break;
        }
    }
    RsNicUnlock();
    if (Slot == RS_MAX_NICS)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlStringCchPrintfW(Name, RTL_NUMBER_OF(Name), L"\\??\\%s", Guid);
    RtlInitUnicodeString(&ObjectName, Name);
    Status = IoGetDeviceObjectPointer(&ObjectName, FILE_READ_ATTRIBUTES,
        &FileObject, &Target);
    if (!NT_SUCCESS(Status)) {
        InterlockedIncrement(&g_NicAttachFailures);
        return Status;
    }

    Status = IoCreateDevice(g_DriverObject, sizeof(RS_NIC_FILTER), NULL,
        Target->DeviceType,
        Target->Characteristics | FILE_DEVICE_SECURE_OPEN, FALSE, &Device);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(FileObject);
        InterlockedIncrement(&g_NicAttachFailures);
        return Status;
    }

    Filter = (PRS_NIC_FILTER)Device->DeviceExtension;
    RtlZeroMemory(Filter, sizeof(*Filter));
    Filter->Magic = RS_NIC_MAGIC;
    KeInitializeSpinLock(&Filter->Lock);
    ExInitializeRundownProtection(&Filter->Rundown);
    RtlCopyMemory(Filter->Mac, Mac, 6);
    RtlStringCchCopyW(Filter->Guid, RS_NIC_GUID_CAP, Guid);

    Device->Flags |= Target->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO |
        DO_POWER_PAGABLE);
    Device->AlignmentRequirement = Target->AlignmentRequirement;
    Device->StackSize = Target->StackSize + 1;

    Filter->Lower = IoAttachDeviceToDeviceStack(Device, Target);
    ObDereferenceObject(FileObject);
    if (!Filter->Lower) {
        InterlockedIncrement(&g_NicAttachFailures);
        IoDeleteDevice(Device);
        return STATUS_NO_SUCH_DEVICE;
    }

    Device->Flags &= ~DO_DEVICE_INITIALIZING;

    RsNicLock();
    if (g_NicDevices[Slot]) {
        /* Another thread won the slot while we were attaching. */
        RsNicUnlock();
        ExWaitForRundownProtectionRelease(&Filter->Rundown);
        IoDetachDevice(Filter->Lower);
        IoDeleteDevice(Device);
        return STATUS_SUCCESS;
    }
    g_NicDevices[Slot] = Device;
    ++g_NicFilters;
    RsNicUnlock();
    return STATUS_SUCCESS;
}

VOID RsNicDetachAll(VOID)
{
    ULONG Index;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return;
    if (!g_NicInitialized)
        return;
    RsNicLock();
    for (Index = 0; Index < RS_MAX_NICS; ++Index) {
        PDEVICE_OBJECT Device = g_NicDevices[Index];
        PRS_NIC_FILTER Filter;
        g_NicDevices[Index] = NULL;
        if (!Device)
            continue;
        Filter = (PRS_NIC_FILTER)Device->DeviceExtension;
        ExWaitForRundownProtectionRelease(&Filter->Rundown);
        if (Filter->Lower) {
            IoDetachDevice(Filter->Lower);
            Filter->Lower = NULL;
        }
        Filter->Magic = 0;
        IoDeleteDevice(Device);
        if (g_NicFilters)
            --g_NicFilters;
    }
    RsNicUnlock();
}

NTSTATUS RsHandleNic(PVOID Buffer, ULONG InputLength)
{
    PRS_NIC_REQUEST Request = (PRS_NIC_REQUEST)Buffer;
    ULONG Index;
    ULONG Needed;

    if (!Buffer || InputLength < sizeof(ULONG) * 3)
        return STATUS_INVALID_PARAMETER;
    if (Request->Clear) {
        RsNicDetachAll();
        return STATUS_SUCCESS;
    }
    if (Request->Count > RS_MAX_NICS)
        return STATUS_INVALID_PARAMETER;
    Needed = (ULONG)FIELD_OFFSET(RS_NIC_REQUEST, Entry) +
        Request->Count * (ULONG)sizeof(RS_NIC_ENTRY);
    if (InputLength < Needed)
        return STATUS_INVALID_PARAMETER;

    for (Index = 0; Index < Request->Count; ++Index) {
        WCHAR Guid[RS_NIC_GUID_CAP];
        RtlStringCchCopyW(Guid, RS_NIC_GUID_CAP, Request->Entry[Index].Guid);
        if (!Guid[0])
            continue;
        RsNicAttach(Guid, Request->Entry[Index].Mac);
    }
    return STATUS_SUCCESS;
}

NTSTATUS RsNicInitialize(VOID)
{
    if (!g_NicInitialized) {
        KeInitializeMutex(&g_NicMutex, 0);
        g_NicInitialized = TRUE;
    }
    return STATUS_SUCCESS;
}
