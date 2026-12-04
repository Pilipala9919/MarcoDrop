/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once

/* This AX101 advertises up to 16 MSI-X entries. Windows owns their assignment.
 * Only the first two messages correspond to the radio's planned boot routes. */
enum { MarcoUmdfMaxMessages = 16, MarcoUmdfBootstrapMessages = 2 };

typedef struct {
    WDFINTERRUPT Objects[MarcoUmdfMaxMessages];
    ULONG Count;
} MARCO_UMDF_INTERRUPTS;

typedef struct { volatile LONG Connected; } MARCO_UMDF_INTERRUPT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MARCO_UMDF_INTERRUPT, MarcoUmdfInterruptContext)

static EVT_WDF_INTERRUPT_ISR MarcoUmdfIdleIsr;
static EVT_WDF_INTERRUPT_ENABLE MarcoUmdfInterruptEnable;
static EVT_WDF_INTERRUPT_DISABLE MarcoUmdfInterruptDisable;

_Use_decl_annotations_
static BOOLEAN MarcoUmdfIdleIsr(WDFINTERRUPT interrupt, ULONG message)
{
    /* No firmware start or NIC interrupt cause has been enabled in this target. */
    UNREFERENCED_PARAMETER(interrupt);
    UNREFERENCED_PARAMETER(message);
    return FALSE;
}

_Use_decl_annotations_
static NTSTATUS MarcoUmdfInterruptEnable(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    UNREFERENCED_PARAMETER(device);
    InterlockedExchange(&MarcoUmdfInterruptContext(interrupt)->Connected, 1);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS MarcoUmdfInterruptDisable(WDFINTERRUPT interrupt, WDFDEVICE device)
{
    UNREFERENCED_PARAMETER(device);
    InterlockedExchange(&MarcoUmdfInterruptContext(interrupt)->Connected, 0);
    return STATUS_SUCCESS;
}

/* WDF owns interrupts created in PrepareHardware and deletes them after the
 * matching ReleaseHardware, also when preparation fails. Keep no stale handles
 * across a PnP rebalance and never delete an interrupt from a power callback. */
static void MarcoUmdfReleaseInterrupts(MARCO_UMDF_INTERRUPTS *state)
{
    memset(state, 0, sizeof(*state));
}

static NTSTATUS MarcoUmdfPrepareInterrupts(WDFDEVICE device, WDFCMRESLIST raw,
    WDFCMRESLIST translated, MARCO_UMDF_INTERRUPTS *state)
{
    ULONG indices[MarcoUmdfMaxMessages];
    ULONG count, i, messages = 0;
    BOOLEAN usable = TRUE;
    const USHORT flags = CM_RESOURCE_INTERRUPT_MESSAGE | CM_RESOURCE_INTERRUPT_LATCHED;
    if (!device || !raw || !translated || !state) return STATUS_INVALID_PARAMETER;
    if (state->Count) return STATUS_INVALID_DEVICE_STATE;
    count = WdfCmResourceListGetCount(raw);
    if (count != WdfCmResourceListGetCount(translated)) return STATUS_DEVICE_CONFIGURATION_ERROR;

    /* Validate the entire grant before creating even the first object. A single
     * line or packed ordinary MSI grant is a valid PnP fallback for staging. */
    for (i = 0; i < count; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(raw, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR t = WdfCmResourceListGetDescriptor(translated, i);
        if (!r || !t || r->Type != t->Type) return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (r->Type != CmResourceTypeInterrupt) continue;
        if ((r->Flags & flags) != (t->Flags & flags)) return STATUS_DEVICE_CONFIGURATION_ERROR;
        if ((r->Flags & CM_RESOURCE_INTERRUPT_MESSAGE) && !r->u.MessageInterrupt.Raw.MessageCount)
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        if ((r->Flags & flags) != flags || r->u.MessageInterrupt.Raw.MessageCount != 1 ||
            r->ShareDisposition != CmResourceShareDeviceExclusive ||
            t->ShareDisposition != CmResourceShareDeviceExclusive || messages == MarcoUmdfMaxMessages) {
            usable = FALSE;
            continue;
        }
        indices[messages++] = i;
    }
    if (!usable) return STATUS_SUCCESS;
    for (i = 0; i < messages; ++i) {
        WDF_INTERRUPT_CONFIG config;
        WDF_OBJECT_ATTRIBUTES attributes;
        NTSTATUS status;
        WDF_INTERRUPT_CONFIG_INIT(&config, MarcoUmdfIdleIsr, NULL);
        config.AutomaticSerialization = FALSE;
        config.InterruptRaw = WdfCmResourceListGetDescriptor(raw, indices[i]);
        config.InterruptTranslated = WdfCmResourceListGetDescriptor(translated, indices[i]);
        config.EvtInterruptEnable = MarcoUmdfInterruptEnable;
        config.EvtInterruptDisable = MarcoUmdfInterruptDisable;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, MARCO_UMDF_INTERRUPT);
        status = WdfInterruptCreate(device, &config, &attributes, &state->Objects[i]);
        if (!NT_SUCCESS(status)) {
            MarcoUmdfReleaseInterrupts(state);
            return status;
        }
        ++state->Count;
    }
    return STATUS_SUCCESS;
}

/* Only for the serialized PostInterruptsEnabled observation. The Windows
 * message number is checked independently of the order of the resource list.
 * No hardware register has been accessed and connectivity says nothing about
 * firmware progress or whether the device has raised an interrupt. */
static ULONG MarcoUmdfConnectedBootstrapMask(const MARCO_UMDF_INTERRUPTS *state)
{
    ULONG i, mask = 0;
    for (i = 0; i < state->Count && i < MarcoUmdfBootstrapMessages; ++i) {
        WDFINTERRUPT interrupt = state->Objects[i];
        WDF_INTERRUPT_INFO info;
        if (!interrupt || !InterlockedCompareExchange(&MarcoUmdfInterruptContext(interrupt)->Connected, 0, 0))
            continue;
        WDF_INTERRUPT_INFO_INIT(&info);
        WdfInterruptGetInfo(interrupt, &info);
        if (info.MessageSignaled && info.MessageNumber == i) mask |= 1u << i;
    }
    return mask;
}
