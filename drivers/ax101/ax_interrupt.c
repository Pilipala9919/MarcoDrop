/* SPDX-License-Identifier: GPL-3.0-only */
#include "ax_interrupt.h"

enum {
    FlowCauses = 0x2800, FlowMask = 0x2804, HardwareCauses = 0x2808,
    HardwareMask = 0x280c, VectorAutoMask = 0x2810, QueueRoutes = 0x2880,
    OtherRoutes = 0x2890, ExplicitAcknowledge = 0x80
};

typedef struct _MARCO_IRQ_VECTOR {
    MARCO_AX101_IRQ* State;
    ULONG Index;
    volatile LONG Connected;
    BOOLEAN Armed;
    BOOLEAN NeedsEoi;
} MARCO_IRQ_VECTOR;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_IRQ_VECTOR, MarcoGetIrqVector)

static EVT_WDF_INTERRUPT_ISR MarcoIrqIsr;
static EVT_WDF_INTERRUPT_DPC MarcoIrqDpc;
static EVT_WDF_INTERRUPT_ENABLE MarcoIrqEnabled;
static EVT_WDF_INTERRUPT_DISABLE MarcoIrqDisabled;
static EVT_WDF_INTERRUPT_SYNCHRONIZE ArmVector, DisarmVector, RearmVector;

static PULONG Cause(MARCO_IRQ_VECTOR* v)
{
    return (PULONG)(v->State->Bar + (v->Index == MarcoIrqFlowVector ? FlowCauses : HardwareCauses));
}
static PULONG Mask(MARCO_IRQ_VECTOR* v)
{
    return (PULONG)(v->State->Bar + (v->Index == MarcoIrqFlowVector ? FlowMask : HardwareMask));
}
static void EndInterrupt(MARCO_IRQ_VECTOR* v)
{
    WRITE_REGISTER_ULONG((PULONG)(v->State->Bar + VectorAutoMask), 1u << v->Index);
}
static void MaskVector(MARCO_IRQ_VECTOR* v)
{
    if (v->Armed) {
        /* Mask this bank and flush the posted MMIO write before teardown. */
        WRITE_REGISTER_ULONG(Mask(v), MAXULONG);
        (void)READ_REGISTER_ULONG(Mask(v));
    }
    v->Armed = FALSE;
    v->NeedsEoi = FALSE;
}

NTSTATUS MarcoIrqCreate(WDFDEVICE device, MARCO_AX101_IRQ* state)
{
    ULONG i;
    KeInitializeEvent(&state->Wake, SynchronizationEvent, FALSE);
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        WDF_INTERRUPT_CONFIG config;
        WDF_OBJECT_ATTRIBUTES attributes;
        MARCO_IRQ_VECTOR* v;
        NTSTATUS status;
        WDF_INTERRUPT_CONFIG_INIT(&config, MarcoIrqIsr, MarcoIrqDpc);
        config.EvtInterruptEnable = MarcoIrqEnabled;
        config.EvtInterruptDisable = MarcoIrqDisabled;
        config.AutomaticSerialization = FALSE;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, MARCO_IRQ_VECTOR);
        status = WdfInterruptCreate(device, &config, &attributes, &state->Vectors[i]);
        if (!NT_SUCCESS(status)) return status;
        v = MarcoGetIrqVector(state->Vectors[i]);
        v->State = state;
        v->Index = i;
    }
    return STATUS_SUCCESS;
}

BOOLEAN MarcoIrqPrepare(MARCO_AX101_IRQ* state, WDFCMRESLIST raw, WDFCMRESLIST translated,
    PUCHAR bar0, ULONG barBytes)
{
    ULONG i, vectors = 0, count = WdfCmResourceListGetCount(raw);
    const USHORT flags = CM_RESOURCE_INTERRUPT_MESSAGE | CM_RESOURCE_INTERRUPT_LATCHED;
    state->Bar = NULL;
    if (!bar0 || barBytes < MarcoIrqBarBytes || count != WdfCmResourceListGetCount(translated)) return FALSE;
    for (i = 0; i < count; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(raw, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);
        if (!r || !t || r->Type != t->Type) return FALSE;
        if (r->Type != CmResourceTypeInterrupt) continue;
        /* For MSI-X the PCI bus supplies one resource pair per message.
         * Multiple ordinary MSI messages share a single raw descriptor. */
        if ((r->Flags & flags) != flags || (t->Flags & flags) != flags ||
            r->u.MessageInterrupt.Raw.MessageCount != 1 ||
            r->ShareDisposition != CmResourceShareDeviceExclusive ||
            t->ShareDisposition != CmResourceShareDeviceExclusive) return FALSE;
        ++vectors;
    }
    if (vectors != MarcoIrqVectorCount) return FALSE;
    state->Bar = bar0;
    return TRUE;
}

_Use_decl_annotations_
static NTSTATUS MarcoIrqEnabled(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    MARCO_IRQ_VECTOR* v = MarcoGetIrqVector(interrupt);
    UNREFERENCED_PARAMETER(device);
    /* The NIC's IRQ routing is configured after reset, by the boot worker. */
    InterlockedExchange(&v->Connected, 1);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS MarcoIrqDisabled(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    MARCO_IRQ_VECTOR* v = MarcoGetIrqVector(interrupt);
    UNREFERENCED_PARAMETER(device);
    MaskVector(v);
    InterlockedExchange(&v->Connected, 0);
    /* D0ExitPreInterruptsDisabled has already woken and joined the owner. */
    InterlockedExchange(&v->State->Active, 0);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
BOOLEAN MarcoIrqBootPairConnected(MARCO_AX101_IRQ *state)
{
    ULONG i;
    if (!state || !state->Bar || state->Vectors[0] == state->Vectors[1]) return FALSE;
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        WDFINTERRUPT interrupt = state->Vectors[i];
        WDF_INTERRUPT_INFO info;
        if (!interrupt || !InterlockedCompareExchange(&MarcoGetIrqVector(interrupt)->Connected, 0, 0))
            return FALSE;
        WDF_INTERRUPT_INFO_INIT(&info);
        WdfInterruptGetInfo(interrupt, &info);
        if (!info.MessageSignaled || info.MessageNumber != i ||
            info.ShareDisposition != CmResourceShareDeviceExclusive) return FALSE;
    }
    return TRUE;
}

_Use_decl_annotations_
static BOOLEAN ArmVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_IRQ_VECTOR* v = MarcoGetIrqVector(interrupt);
    const ULONG owned = MarcoIrqOwnedMask(v->Index);
    ULONG pending, maskAfterWrite;
    PUCHAR bar = v->State->Bar;
    UNREFERENCED_PARAMETER(context);
    if (!InterlockedCompareExchange(&v->Connected, 0, 0) || !bar || v->Armed) return FALSE;
    pending = READ_REGISTER_ULONG(Cause(v));
    if (MarcoIrqReadFailed(pending)) return FALSE;
    WRITE_REGISTER_ULONG(Mask(v), MAXULONG);
    WRITE_REGISTER_ULONG(Cause(v), pending & owned);
    if (v->Index == MarcoIrqFlowVector) {
        WRITE_REGISTER_UCHAR(bar + QueueRoutes, ExplicitAcknowledge);
        WRITE_REGISTER_UCHAR(bar + OtherRoutes + 5, ExplicitAcknowledge); /* FH error bit 21 */
    } else {
        /* HW bit n is IVAR slot 16+n. Each maps to message 1, explicit W1C. */
        const ULONG bits[] = {0, 3, 6, 7, 25, 29};
        ULONG n;
        for (n = 0; n < RTL_NUMBER_OF(bits); ++n)
            WRITE_REGISTER_UCHAR(bar + OtherRoutes + 16 + bits[n], ExplicitAcknowledge | 1);
    }
    EndInterrupt(v);
    v->NeedsEoi = FALSE;
    v->Armed = TRUE;
    WRITE_REGISTER_ULONG(Mask(v), ~owned);
    maskAfterWrite = READ_REGISTER_ULONG(Mask(v));
    /* Reserved bits can read back zero. Check the enabled bits only. */
    if (maskAfterWrite & owned) {
        MaskVector(v);
        return FALSE;
    }
    return TRUE;
}

NTSTATUS MarcoIrqArm(MARCO_AX101_IRQ* state)
{
    ULONG i;
    if (!state->Bar) return STATUS_NOT_SUPPORTED;
    if (!MarcoIrqBootPairConnected(state)) return STATUS_DEVICE_NOT_READY;
    if (InterlockedCompareExchange(&state->Active, 1, 0) != 0) return STATUS_INVALID_DEVICE_STATE;
    KeClearEvent(&state->Wake);
    InterlockedExchange(&state->Pending, 0);
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        if (!WdfInterruptSynchronize(state->Vectors[i], ArmVector, NULL)) {
            MarcoIrqDisarm(state);
            return STATUS_DEVICE_NOT_READY;
        }
    }
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static BOOLEAN MarcoIrqIsr(WDFINTERRUPT interrupt, ULONG messageId)
{
    MARCO_IRQ_VECTOR* v = MarcoGetIrqVector(interrupt);
    ULONG cause, events;
    UNREFERENCED_PARAMETER(messageId); /* KMDF has already selected this MSI-X object. */
    if (!v->Armed) return FALSE;
    cause = READ_REGISTER_ULONG(Cause(v));
    events = MarcoIrqDecode(v->Index, cause);
    if (MarcoIrqReadFailed(cause)) {
        /* A disappearing device does not own any valid status bits. */
        v->Armed = FALSE;
    } else {
        if (!events) {
            EndInterrupt(v);
            return FALSE;
        }
        WRITE_REGISTER_ULONG(Cause(v), cause & MarcoIrqOwnedMask(v->Index));
        /* The NIC auto-masked this vector. The passive worker unmasks
         * after processing its previous batch, bounding interrupt pressure. */
        v->NeedsEoi = TRUE;
    }
    InterlockedOr(&v->State->Pending, (LONG)events);
    (void)WdfInterruptQueueDpcForIsr(interrupt);
    return TRUE;
}

_Use_decl_annotations_
static void MarcoIrqDpc(WDFINTERRUPT interrupt, WDFOBJECT object)
{
    MARCO_AX101_IRQ *state = MarcoGetIrqVector(interrupt)->State;
    UNREFERENCED_PARAMETER(object);
    KeSetEvent(&state->Wake, IO_NO_INCREMENT, FALSE);
    if (InterlockedCompareExchange(&state->RuntimeEnabled, 0, 0))
        WdfWorkItemEnqueue(state->RuntimeWork);
}

_Use_decl_annotations_
static BOOLEAN RearmVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    MARCO_IRQ_VECTOR* v = MarcoGetIrqVector(interrupt);
    UNREFERENCED_PARAMETER(context);
    if (InterlockedCompareExchange(&v->Connected, 0, 0) && v->Armed && v->NeedsEoi) {
        v->NeedsEoi = FALSE;
        EndInterrupt(v);
    }
    return TRUE;
}

void MarcoIrqRearm(MARCO_AX101_IRQ *state)
{
    ULONG i;
    for (i = 0; i < MarcoIrqVectorCount; ++i)
        (void)WdfInterruptSynchronize(state->Vectors[i], RearmVector, NULL);
}

NTSTATUS MarcoIrqWait(MARCO_AX101_IRQ* state, LONGLONG deadline, ULONG* events)
{
    *events = 0;
    for (;;) {
        LONGLONG now = (LONGLONG)KeQueryInterruptTime();
        LARGE_INTEGER interval;
        NTSTATUS status;
        if (!InterlockedCompareExchange(&state->Active, 0, 0)) return STATUS_CANCELLED;
        if (deadline <= now) return STATUS_IO_TIMEOUT;
        *events = (ULONG)InterlockedExchange(&state->Pending, 0);
        if (*events) return STATUS_SUCCESS;
        MarcoIrqRearm(state);
        interval.QuadPart = now - deadline;
        status = KeWaitForSingleObject(&state->Wake, Executive, KernelMode, FALSE, &interval);
        if (status == STATUS_TIMEOUT) return STATUS_IO_TIMEOUT;
        if (!NT_SUCCESS(status)) return status;
    }
}

void MarcoIrqCancelWait(MARCO_AX101_IRQ* state)
{
    InterlockedExchange(&state->RuntimeEnabled, 0);
    InterlockedExchange(&state->Active, 0);
    KeSetEvent(&state->Wake, IO_NO_INCREMENT, FALSE);
}
_Use_decl_annotations_
static BOOLEAN DisarmVector(WDFINTERRUPT interrupt, WDFCONTEXT context)
{
    UNREFERENCED_PARAMETER(context);
    MaskVector(MarcoGetIrqVector(interrupt));
    return TRUE;
}
void MarcoIrqDisarm(MARCO_AX101_IRQ* state)
{
    ULONG i;
    if (state->Bar) {
        for (i = 0; i < MarcoIrqVectorCount; ++i)
            (void)WdfInterruptSynchronize(state->Vectors[i], DisarmVector, NULL);
    }
    MarcoIrqCancelWait(state);
    InterlockedExchange(&state->Pending, 0);
}
void MarcoIrqRelease(MARCO_AX101_IRQ* state)
{
    /* Called after the framework disconnected the IRQs. The DPC only
     * signals a device-lifetime event and never dereferences BAR or DMA. */
    state->Bar = NULL;
}
