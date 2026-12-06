/* main.c - driver entry and dispatch.
 *
 * Lesson: the control device is matched before any filter device, because a
 * filter device carries a different device extension. Every request is
 * authenticated with the key the mapper generated, and every handler validates
 * the message length before touching memory.
 */
#include "rs_internal.h"

ULONG g_SessionKey = 0;
PDRIVER_OBJECT g_DriverObject = NULL;
PDEVICE_OBJECT g_ControlDevice = NULL;
volatile LONG g_Closed = 0;
ULONG_PTR g_ImageBase = 0;
ULONG g_ImageSize = 0;
BOOLEAN g_MappedImage = FALSE;

PDEVICE_OBJECT g_Filters[RS_MAX_DISKS] = { 0 };
ULONG g_FilterCount = 0;
ULONG g_AttachFailures = 0;
KMUTEX g_FilterMutex;
volatile LONG g_PendingQueries = 0;
KEVENT g_QueriesDrained;

ULONG g_SmbiosTables = 0;
NTSTATUS g_LastSmbiosStatus = STATUS_NOT_FOUND;
ULONG g_SmbCandidates = 0;
ULONG g_SmbValidTables = 0;
ULONG g_BigPoolCount = 0;
ULONG g_BigPoolStride = 0;
NTSTATUS g_BigPoolStatus = STATUS_NOT_FOUND;
NTSTATUS g_ExtensionStatus = STATUS_NOT_FOUND;
NTSTATUS g_ImageStatus = STATUS_NOT_FOUND;
ULONG g_BigPoolPages = 0;
ULONG g_PhysicalPages = 0;
NTSTATUS g_PhysicalStatus = STATUS_NOT_FOUND;
ULONG_PTR g_NtosBase = 0;
ULONG64 g_PhysicalVariable0 = 0;
ULONG64 g_PhysicalValue0 = 0;
ULONG64 g_PhysicalVariable1 = 0;
ULONG64 g_PhysicalValue1 = 0;
ULONG g_PhysicalAvailable0 = 0;
ULONG g_PhysicalAvailable1 = 0;
ULONG g_PhysicalLength0 = 0;
ULONG g_PhysicalLength1 = 0;
LONG g_PhysicalMapStatus0 = STATUS_NOT_FOUND;
LONG g_PhysicalMapStatus1 = STATUS_NOT_FOUND;
LONG g_PhysicalValidate0 = STATUS_NOT_FOUND;
LONG g_PhysicalValidate1 = STATUS_NOT_FOUND;
UCHAR g_PhysicalProbe0[32];
UCHAR g_PhysicalProbe1[32];
LONG g_PhysicalResult0 = STATUS_NOT_FOUND;
LONG g_PhysicalResult1 = STATUS_NOT_FOUND;
ULONG g_PhysicalFound0 = 0;
ULONG g_PhysicalFound1 = 0;
ULONG g_PhysicalApplied0 = 0;
ULONG g_PhysicalApplied1 = 0;
LONG g_PhysicalWrite0 = STATUS_NOT_FOUND;
LONG g_PhysicalWrite1 = STATUS_NOT_FOUND;
UCHAR g_PhysicalSystem0[RS_SERIAL_CAP];
UCHAR g_PhysicalSystem1[RS_SERIAL_CAP];
LONG g_FirmwareHookStatus = STATUS_NOT_FOUND;
ULONG g_FirmwareCalls = 0;
ULONG g_FirmwarePrefixMatches = 0;
ULONG g_FirmwareProvider = 0;
ULONG64 g_FirmwareBuffer = 0;
ULONG g_FirmwareBufferLength = 0;

static ULONG RsMix(ULONG Value)
{
    ULONGLONG Z = (ULONGLONG)Value + 0x9E3779B97F4A7C15ULL;
    Z = (Z ^ (Z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    Z = (Z ^ (Z >> 27)) * 0x94D049BB133111EBULL;
    Z ^= Z >> 31;
    return (ULONG)(Z ^ (Z >> 32)) ^ RT_ID_SEED;
}

static NTSTATUS RsReadBootIdentifier(PULONG Identifier)
{
    UNICODE_STRING KeyPath;
    UNICODE_STRING ValueName;
    OBJECT_ATTRIBUTES Attributes;
    HANDLE KeyHandle = NULL;
    NTSTATUS Status;
    ULONG Value = 0;

    *Identifier = 0;
    RtlInitUnicodeString(&KeyPath,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager"
        L"\\Memory Management\\PrefetchParameters");
    RtlInitUnicodeString(&ValueName, L"BootId");
    InitializeObjectAttributes(&Attributes, &KeyPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    Status = ZwOpenKey(&KeyHandle, KEY_READ, &Attributes);
    if (!NT_SUCCESS(Status))
        return Status;

    {
        UCHAR Buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)] = { 0 };
        ULONG Length = 0;
        Status = ZwQueryValueKey(KeyHandle, &ValueName, KeyValuePartialInformation,
            Buffer, sizeof(Buffer), &Length);
        if (NT_SUCCESS(Status)) {
            PKEY_VALUE_PARTIAL_INFORMATION Info =
                (PKEY_VALUE_PARTIAL_INFORMATION)Buffer;
            if (Info->Type == REG_DWORD && Info->DataLength == sizeof(ULONG))
                Value = *(ULONG*)Info->Data;
            else
                Status = STATUS_OBJECT_TYPE_MISMATCH;
        }
    }

    ZwClose(KeyHandle);
    *Identifier = Value;
    return Status;
}

VOID RsDeriveIdentity(VOID)
{
    ULONG BootId = 0;
    RsReadBootIdentifier(&BootId);
    g_SessionKey = BootId ? RsMix(BootId ^ RT_KEY_SALT) : 0x52C19E47UL;
    if (!g_SessionKey)
        g_SessionKey = 0x52C19E47UL;
}

#define RS_KERNEL_VA_MIN 0xFFFF800000000000ULL

static BOOLEAN RsRangeValid(ULONG_PTR Address, SIZE_T Size)
{
    if (!Size)
        return TRUE;
    if (Address + Size - 1 < Address)
        return FALSE;
    if (Address < RS_KERNEL_VA_MIN)
        return FALSE;
    return TRUE;
}

static NTSTATUS RsCopyKernelSome(PVOID Local, ULONG_PTR KernelAddress,
    SIZE_T Size, int Write, PSIZE_T Transferred)
{
    MM_COPY_ADDRESS Source;
    SIZE_T Done = 0;
    NTSTATUS Status;

    if (Transferred)
        *Transferred = 0;
    if (!Local || !RsRangeValid(KernelAddress, Size) ||
        KeGetCurrentIrql() > APC_LEVEL)
        return STATUS_INVALID_ADDRESS;
    if (!Size)
        return STATUS_SUCCESS;

    /* MmCopyMemory sube IRQL internamente y no puede traer una pagina
     * paginada ni invalida: una direccion mala en medio del rango revienta
     * con 0xA a DISPATCH_LEVEL.  Y un driver mapeado a mano no tiene tablas
     * de excepcion, asi que __try no lo captura.  Se recorta el rango a las
     * paginas residentes y, si se ha tenido que cortar, se devuelve
     * STATUS_PARTIAL_COPY para que el llamador no de por buena la copia. */
    {
        ULONG_PTR First = KernelAddress & ~(ULONG_PTR)0xFFF;
        ULONG_PTR Last = KernelAddress + Size - 1;
        ULONG_PTR Page;
        BOOLEAN Trimmed = FALSE;

        for (Page = First; Page <= Last; Page += 0x1000) {
            if (MmIsAddressValid((PVOID)Page)) {
                if (Last - Page < 0x1000)
                    break;
                continue;
            }
            if (Page <= KernelAddress)
                return STATUS_INVALID_ADDRESS;
            Size = (SIZE_T)(Page - KernelAddress);
            Trimmed = TRUE;
            break;
        }
        if (!Size)
            return STATUS_INVALID_ADDRESS;
        if (Trimmed && Size < 4)
            return STATUS_INVALID_ADDRESS;
    }

    Source.VirtualAddress = Write ? Local : (PVOID)KernelAddress;
    Status = MmCopyMemory(Write ? (PVOID)KernelAddress : Local,
        Source, Size, MM_COPY_MEMORY_VIRTUAL, &Done);
    if (Transferred)
        *Transferred = Done;
    if (NT_SUCCESS(Status) && Done != Size)
        return STATUS_PARTIAL_COPY;
    return Status;
}

NTSTATUS RsCopyKernel(PVOID Local, ULONG_PTR KernelAddress, SIZE_T Size, int Write)
{
    return RsCopyKernelSome(Local, KernelAddress, Size, Write, NULL);
}

NTSTATUS RsReadKernelSome(PVOID Local, ULONG_PTR KernelAddress, SIZE_T Size,
    PSIZE_T Read)
{
    return RsCopyKernelSome(Local, KernelAddress, Size, 0, Read);
}

static NTSTATUS RsCreateClose(PDEVICE_OBJECT Device, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Device);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS RsShutdown(VOID)
{
    NTSTATUS Status;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;
    InterlockedExchange(&g_Closed, 1);
    RsCiRestore();
    RsFirmwareUnhook();
    RsWmiDetach();
    RsNicDetachAll();
    Status = RsDetachAll();
    if (!NT_SUCCESS(Status)) {
        InterlockedExchange(&g_Closed, 0);
        return Status;
    }

    if (g_ControlDevice) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
    }
    return STATUS_SUCCESS;
}

/* Called by NtUnloadDriver on the service path.  The device is usually gone
 * already (RT_OP_DISABLE tears it down), so this only has to release the
 * filter/WMI attachments and any device that survived.  The code integrity bit
 * is put back here too, so an unload that skipped RT_OP_DISABLE still leaves the
 * boot configuration looking the way the user set it. */
static VOID RsUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    InterlockedExchange(&g_Closed, 1);
    RsCiRestore();
    RsFirmwareUnhook();
    RsWmiDetach();
    RsNicDetachAll();
    RsDetachAll();
    if (g_ControlDevice) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
    }
}

static NTSTATUS RsHandleProbe(PVOID Buffer, ULONG InputLength,
    ULONG OutputLength, PULONG Information)
{
    RS_PROBE_REPLY Reply;

    if (InputLength < sizeof(RS_PROBE_REQUEST) ||
        OutputLength < sizeof(RS_PROBE_REPLY) ||
        ((PRS_PROBE_REQUEST)Buffer)->Magic != RS_PROBE_MAGIC)
        return STATUS_INVALID_PARAMETER;

    Reply.Magic = RS_REPLY_MAGIC;
    Reply.Version = RS_PROTOCOL_VERSION;
    RtlCopyMemory(Buffer, &Reply, sizeof(Reply));
    *Information = sizeof(Reply);
    return STATUS_SUCCESS;
}

static NTSTATUS RsHandleStatus(PVOID Buffer, ULONG InputLength,
    ULONG OutputLength, PULONG Information)
{
    RS_STATUS_REPLY Reply;

    UNREFERENCED_PARAMETER(InputLength);
    if (OutputLength < sizeof(RS_STATUS_REPLY))
        return STATUS_BUFFER_TOO_SMALL;

    RtlZeroMemory(&Reply, sizeof(Reply));
    Reply.Filters = g_FilterCount;
    Reply.ActiveSerials = RsActiveSerialCount();
    Reply.AttachFailures = g_AttachFailures;
    Reply.SmbiosTables = g_SmbiosTables;
    Reply.LastSmbiosStatus = g_LastSmbiosStatus;
    Reply.Closed = (ULONG)g_Closed;
    Reply.Candidates = g_SmbCandidates;
    Reply.ValidTables = g_SmbValidTables;
    Reply.BigPoolCount = g_BigPoolCount;
    Reply.BigPoolStride = g_BigPoolStride;
    Reply.BigPoolStatus = g_BigPoolStatus;
    Reply.ExtensionStatus = g_ExtensionStatus;
    Reply.ImageStatus = g_ImageStatus;
    Reply.BigPoolPages = g_BigPoolPages;
    Reply.PhysicalPages = g_PhysicalPages;
    Reply.PhysicalStatus = g_PhysicalStatus;
    Reply.NtosBase = g_NtosBase;
    Reply.PhysicalVariable0 = g_PhysicalVariable0;
    Reply.PhysicalValue0 = g_PhysicalValue0;
    Reply.PhysicalVariable1 = g_PhysicalVariable1;
    Reply.PhysicalValue1 = g_PhysicalValue1;
    Reply.PhysicalAvailable0 = g_PhysicalAvailable0;
    Reply.PhysicalAvailable1 = g_PhysicalAvailable1;
    Reply.PhysicalLength0 = g_PhysicalLength0;
    Reply.PhysicalLength1 = g_PhysicalLength1;
    Reply.PhysicalMapStatus0 = g_PhysicalMapStatus0;
    Reply.PhysicalMapStatus1 = g_PhysicalMapStatus1;
    Reply.PhysicalValidate0 = g_PhysicalValidate0;
    Reply.PhysicalValidate1 = g_PhysicalValidate1;
    RtlCopyMemory(Reply.PhysicalProbe0, g_PhysicalProbe0,
        sizeof(Reply.PhysicalProbe0));
    RtlCopyMemory(Reply.PhysicalProbe1, g_PhysicalProbe1,
        sizeof(Reply.PhysicalProbe1));
    Reply.PhysicalResult0 = g_PhysicalResult0;
    Reply.PhysicalResult1 = g_PhysicalResult1;
    Reply.PhysicalFound0 = g_PhysicalFound0;
    Reply.PhysicalFound1 = g_PhysicalFound1;
    Reply.PhysicalApplied0 = g_PhysicalApplied0;
    Reply.PhysicalApplied1 = g_PhysicalApplied1;
    Reply.PhysicalWrite0 = g_PhysicalWrite0;
    Reply.PhysicalWrite1 = g_PhysicalWrite1;
    RtlCopyMemory(Reply.PhysicalSystem0, g_PhysicalSystem0,
        sizeof(Reply.PhysicalSystem0));
    RtlCopyMemory(Reply.PhysicalSystem1, g_PhysicalSystem1,
        sizeof(Reply.PhysicalSystem1));
    Reply.FirmwareHookStatus = g_FirmwareHookStatus;
    Reply.FirmwareCalls = g_FirmwareCalls;
    Reply.FirmwarePrefixMatches = g_FirmwarePrefixMatches;
    Reply.FirmwareProvider = g_FirmwareProvider;
    Reply.FirmwareBuffer = g_FirmwareBuffer;
    Reply.FirmwareBufferLength = g_FirmwareBufferLength;
    Reply.NicFilters = g_NicFilters;
    Reply.NicAttachFailures = g_NicAttachFailures;
    Reply.CiCleanStatus = g_CiCleanStatus;
    Reply.CiActive = g_CiActive;
    RtlCopyMemory(Buffer, &Reply, sizeof(Reply));
    *Information = sizeof(Reply);
    return STATUS_SUCCESS;
}

static NTSTATUS RsDispatch(PDEVICE_OBJECT Device, PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PVOID Buffer;
    ULONG InputLength;
    ULONG OutputLength;
    ULONG Code;
    ULONG Information = 0;
    NTSTATUS Status = STATUS_INVALID_PARAMETER;

    if (Device != g_ControlDevice) {
        if (RsWmiIsFilter(Device))
            return RsWmiDispatch(Device, Irp);
        if (RsNicIsFilter(Device))
            return RsNicDispatch(Device, Irp);
        if (Stack->MajorFunction == IRP_MJ_DEVICE_CONTROL)
            return RsDiskControl(Device, Irp);
        if (Stack->MajorFunction == IRP_MJ_PNP)
            return RsDiskPnp(Device, Irp);
        return RsDiskPass(Device, Irp);
    }

    if (Stack->MajorFunction == IRP_MJ_CREATE ||
        Stack->MajorFunction == IRP_MJ_CLOSE ||
        Stack->MajorFunction == IRP_MJ_CLEANUP)
        return RsCreateClose(Device, Irp);
    if (Stack->MajorFunction != IRP_MJ_DEVICE_CONTROL)
        return RsCreateClose(Device, Irp);

    Buffer = Irp->AssociatedIrp.SystemBuffer;
    InputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    Code = Stack->Parameters.DeviceIoControl.IoControlCode;

    if (InterlockedCompareExchange(&g_Closed, 1, 1) && Code != RT_OP_STATUS)
        Status = STATUS_DELETE_PENDING;
    else if (!Buffer || InputLength < sizeof(ULONG))
        Status = STATUS_INVALID_PARAMETER;
    else if (*(ULONG*)Buffer != g_SessionKey)
        Status = STATUS_ACCESS_DENIED;
    else {
        switch (Code) {
        case RT_OP_PROBE:
            Status = RsHandleProbe(Buffer, InputLength, OutputLength, &Information);
            break;
        case RT_OP_SERIAL:
            Status = RsHandleSerial(Buffer, InputLength);
            break;
        case RT_OP_SMBIOS:
            Status = RsHandleSmbios(Buffer, InputLength, OutputLength, &Information);
            break;
        case RT_OP_STATUS:
            Status = RsHandleStatus(Buffer, InputLength, OutputLength, &Information);
            break;
        case RT_OP_DISABLE:
            Status = RsShutdown();
            break;
        case RT_OP_NIC:
            Status = RsHandleNic(Buffer, InputLength);
            break;
        case RT_OP_GPU:
            Status = RsHandleGpu(Buffer, InputLength, OutputLength,
                &Information);
            break;
        default:
            Information = Code;
            Status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }

    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS RsInitialize(PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING DeviceName;
    PDEVICE_OBJECT Device = NULL;
    NTSTATUS Status = STATUS_OBJECT_NAME_COLLISION;
    ULONG Attempt;

    UNREFERENCED_PARAMETER(RegistryPath);
    g_DriverObject = DriverObject;
    KeInitializeMutex(&g_FilterMutex, 0);
    KeInitializeEvent(&g_QueriesDrained, NotificationEvent, TRUE);

    for (Attempt = 0; Attempt < RT_ATTEMPTS; ++Attempt) {
        WCHAR Name[48];
        RtlStringCchPrintfW(Name, RTL_NUMBER_OF(Name),
            Attempt ? L"\\Device\\" RT_NAME_BASE L"%lu" : L"\\Device\\" RT_NAME_BASE, Attempt);
        RtlInitUnicodeString(&DeviceName, Name);
        Status = IoCreateDevice(DriverObject, 0, &DeviceName,
            FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &Device);
        if (Status != STATUS_OBJECT_NAME_COLLISION)
            break;
    }
    if (!NT_SUCCESS(Status))
        return Status;

    Device->Flags |= DO_BUFFERED_IO;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_READ] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_WRITE] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_SYSTEM_CONTROL] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_PNP] = RsDispatch;
    DriverObject->MajorFunction[IRP_MJ_POWER] = RsDispatch;
    DriverObject->DriverUnload = RsUnload;

    if (g_MappedImage) {
        DriverObject->DriverStart = (PVOID)g_ImageBase;
        DriverObject->DriverSize = g_ImageSize;
    }

    g_ControlDevice = Device;
    Device->Flags &= ~DO_DEVICE_INITIALIZING;

    /* El fallo se ignora: sin la limpieza el resto del spoofer sigue sirviendo,
     * solo que EAC volveria a dar 30007 con testsigning activo.  El estado queda
     * en g_CiCleanStatus y el apply lo consulta por RT_OP_STATUS. */
    RsCiClean();

    RsNicInitialize();
    RsWmiAttach();
    return STATUS_SUCCESS;
}

static BOOLEAN RsIsMappedEntry(ULONG Marker)
{
    ULONG Size;
    if (!(Marker & RT_MAPPED_MARK))
        return FALSE;
    Size = Marker & ~RT_MAPPED_MARK;
    return Size >= 0x1000 && Size <= 0x2000000 && (Size & 0xFFF) == 0;
}

NTSTATUS DriverEntry(PVOID ParameterOne, PVOID ParameterTwo)
{
    ULONG Marker = (ULONG)(ULONG_PTR)ParameterTwo;
    NTSTATUS Status = STATUS_OBJECT_NAME_COLLISION;
    ULONG Attempt;

    g_Closed = 0;
    RsDeriveIdentity();

    if (!RsIsMappedEntry(Marker)) {
        g_DriverObject = (PDRIVER_OBJECT)ParameterOne;
        return RsInitialize(g_DriverObject, (PUNICODE_STRING)ParameterTwo);
    }

    g_MappedImage = TRUE;
    g_ImageBase = (ULONG_PTR)ParameterOne;
    g_ImageSize = Marker & ~RT_MAPPED_MARK;

    for (Attempt = 0; Attempt < RT_ATTEMPTS; ++Attempt) {
        UNICODE_STRING DriverName;
        WCHAR Name[48];
        RtlStringCchPrintfW(Name, RTL_NUMBER_OF(Name),
            Attempt ? L"\\Driver\\" RT_NAME_BASE L"%lu" : L"\\Driver\\" RT_NAME_BASE, Attempt);
        RtlInitUnicodeString(&DriverName, Name);
        Status = IoCreateDriver(&DriverName, RsInitialize);
        if (Status != STATUS_OBJECT_NAME_COLLISION)
            break;
    }
    return Status;
}