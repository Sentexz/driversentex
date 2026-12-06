#ifndef FELONIOUS_DRIVER_INTERNAL_H
#define FELONIOUS_DRIVER_INTERNAL_H

#include <ntddk.h>
#include <ntimage.h>
#include <ntddstor.h>
#include <ntstrsafe.h>
#include "../shared/protocol.h"

#ifndef STATUS_NO_MATCH
#define STATUS_NO_MATCH ((NTSTATUS)0xC0000272L)
#endif

NTKERNELAPI NTSTATUS IoCreateDriver(
    PUNICODE_STRING DriverName,
    PDRIVER_INITIALIZE InitializationFunction);
NTKERNELAPI NTSTATUS ObOpenObjectByPointer(
    PVOID Object,
    ULONG HandleAttributes,
    PVOID PassedAccessState,
    ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PHANDLE Handle);
NTSYSAPI POBJECT_TYPE NTAPI ObGetObjectType(PVOID Object);
NTSYSAPI NTSTATUS NTAPI ObReferenceObjectByName(
    PUNICODE_STRING Name,
    ULONG Attributes,
    PACCESS_STATE AccessState,
    ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID ParseContext,
    PVOID* Object);
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    ULONG Class,
    PVOID Buffer,
    ULONG Length,
    PULONG ReturnLength);

extern ULONG g_SessionKey;
extern PDRIVER_OBJECT g_DriverObject;
extern PDEVICE_OBJECT g_ControlDevice;
extern volatile LONG g_Closed;
extern ULONG_PTR g_ImageBase;
extern ULONG g_ImageSize;
extern BOOLEAN g_MappedImage;

extern PDEVICE_OBJECT g_Filters[RS_MAX_DISKS];
extern ULONG g_FilterCount;
extern ULONG g_AttachFailures;
extern KMUTEX g_FilterMutex;
extern volatile LONG g_PendingQueries;
extern KEVENT g_QueriesDrained;

#define RS_BUFFER_SIZE (RS_SMBIOS_MAX + 0x1000UL)

typedef struct _RS_SMB_SCAN {
    PUCHAR Work;
    PUCHAR Original;
    PUCHAR Pointers;
    PUCHAR Nested;
    PUCHAR Sweep;
    PPHYSICAL_MEMORY_RANGE PhysicalRanges;
    ULONG Candidates;
    ULONG ValidTables;
} RS_SMB_SCAN, *PRS_SMB_SCAN;

int RsTryCandidate(ULONG_PTR Address, const RS_SMBIOS_REQUEST* Request,
    PRS_SMB_SCAN Scan, ULONG* FoundMask, ULONG* AppliedMask,
    NTSTATUS* WriteStatus);

extern ULONG g_SmbiosTables;
extern NTSTATUS g_LastSmbiosStatus;
extern ULONG g_SmbCandidates;
extern ULONG g_SmbValidTables;
extern ULONG g_BigPoolCount;
extern ULONG g_BigPoolStride;
extern NTSTATUS g_BigPoolStatus;
extern NTSTATUS g_ExtensionStatus;
extern NTSTATUS g_ImageStatus;
extern ULONG g_BigPoolPages;
extern ULONG g_PhysicalPages;
extern NTSTATUS g_PhysicalStatus;
extern ULONG_PTR g_NtosBase;
extern ULONG64 g_PhysicalVariable0;
extern ULONG64 g_PhysicalValue0;
extern ULONG64 g_PhysicalVariable1;
extern ULONG64 g_PhysicalValue1;
extern ULONG g_PhysicalAvailable0;
extern ULONG g_PhysicalAvailable1;
extern ULONG g_PhysicalLength0;
extern ULONG g_PhysicalLength1;
extern LONG g_PhysicalMapStatus0;
extern LONG g_PhysicalMapStatus1;
extern LONG g_PhysicalValidate0;
extern LONG g_PhysicalValidate1;
extern UCHAR g_PhysicalProbe0[32];
extern UCHAR g_PhysicalProbe1[32];
extern LONG g_PhysicalResult0;
extern LONG g_PhysicalResult1;
extern ULONG g_PhysicalFound0;
extern ULONG g_PhysicalFound1;
extern ULONG g_PhysicalApplied0;
extern ULONG g_PhysicalApplied1;
extern LONG g_PhysicalWrite0;
extern LONG g_PhysicalWrite1;
extern UCHAR g_PhysicalSystem0[RS_SERIAL_CAP];
extern UCHAR g_PhysicalSystem1[RS_SERIAL_CAP];
extern LONG g_FirmwareHookStatus;
extern ULONG g_FirmwareCalls;
extern ULONG g_FirmwarePrefixMatches;
extern ULONG g_FirmwareProvider;
extern ULONG64 g_FirmwareBuffer;
extern ULONG g_FirmwareBufferLength;
extern ULONG g_NicFilters;
extern ULONG g_NicAttachFailures;

NTSTATUS RsCopyKernel(PVOID Local, ULONG_PTR KernelAddress, SIZE_T Size, int Write);
NTSTATUS RsReadKernelSome(PVOID Local, ULONG_PTR KernelAddress, SIZE_T Size, PSIZE_T Read);
VOID RsDeriveIdentity(VOID);
NTSTATUS RsShutdown(VOID);

NTSTATUS RsHandleSerial(PVOID Buffer, ULONG InputLength);
ULONG RsActiveSerialCount(VOID);
NTSTATUS RsAttachDisk(ULONG Index);
NTSTATUS RsDiskControl(PDEVICE_OBJECT Device, PIRP Irp);
NTSTATUS RsDiskPass(PDEVICE_OBJECT Device, PIRP Irp);
NTSTATUS RsDiskPnp(PDEVICE_OBJECT Device, PIRP Irp);
NTSTATUS RsDetachAll(VOID);

NTSTATUS RsHandleSmbios(PVOID Buffer, ULONG InputLength, ULONG OutputLength,
    PULONG Information);
NTSTATUS RsHandleNic(PVOID Buffer, ULONG InputLength);
NTSTATUS RsHandleGpu(PVOID Buffer, ULONG InputLength, ULONG OutputLength,
    PULONG Information);

/* Estado de la limpieza del bit de test signing.  Se publica en el reply de
 * status para que el cliente sepa si el parche sigue vivo y con que resultado
 * termino el ultimo intento. */
extern volatile LONG g_CiActive;
extern LONG g_CiCleanStatus;

NTSTATUS RsCiClean(VOID);
NTSTATUS RsCiRestore(VOID);
ULONG RsCiHitCount(VOID);

BOOLEAN RsNicIsFilter(PDEVICE_OBJECT Device);
NTSTATUS RsNicDispatch(PDEVICE_OBJECT Device, PIRP Irp);
NTSTATUS RsNicAttach(const WCHAR* Guid, const UCHAR Mac[6]);
VOID RsNicDetachAll(VOID);
NTSTATUS RsNicInitialize(VOID);

BOOLEAN RsWmiIsFilter(PDEVICE_OBJECT Device);
ULONG RsWmiActive(VOID);
VOID RsWmiConfigure(const RS_SMBIOS_REQUEST* Request);
NTSTATUS RsWmiDispatch(PDEVICE_OBJECT Device, PIRP Irp);
NTSTATUS RsWmiAttach(VOID);
VOID RsWmiDetach(VOID);

VOID RsFirmwareConfigure(const RS_SMBIOS_REQUEST* Request);
ULONG RsFirmwareActive(VOID);
NTSTATUS RsFirmwareHook(VOID);
VOID RsFirmwareUnhook(VOID);

/* SDK anteriores a 2004 no declaran ExAllocatePool2 ni POOL_FLAG_*.  El codigo
 * solo usa la variante no paginada y no depende de que el bloque venga a cero,
 * asi que el equivalente con tag es seguro. */
#ifndef POOL_FLAG_NON_PAGED
#define ExAllocatePool2(flags, size, tag) \
    ExAllocatePoolWithTag(NonPagedPoolNx, (size), (tag))
#endif

#endif /* FELONIOUS_DRIVER_INTERNAL_H */