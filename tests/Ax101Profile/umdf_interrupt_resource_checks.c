/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef NDEBUG
#error This fixture requires assertions.
#endif

typedef uint8_t BOOLEAN;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS, LONG;
typedef void *WDFDEVICE;
typedef struct MockInterrupt *WDFINTERRUPT;
typedef struct {
    uint8_t Type, ShareDisposition;
    USHORT Flags;
    union {
        struct {
            union {
                struct { USHORT Group, MessageCount; ULONG Vector; } Raw;
                struct { ULONG Level, Vector; } Translated;
            };
        } MessageInterrupt;
    } u;
} CM_PARTIAL_RESOURCE_DESCRIPTOR, *PCM_PARTIAL_RESOURCE_DESCRIPTOR;
typedef struct {
    CM_PARTIAL_RESOURCE_DESCRIPTOR items[20];
    unsigned count, missing; /* missing is one-based; zero means all present. */
} List, *WDFCMRESLIST;
enum {
    CmResourceTypeMemory = 3, CmResourceTypeInterrupt = 2,
    CmResourceShareDeviceExclusive = 1, CmResourceShareShared = 3,
    CM_RESOURCE_INTERRUPT_LATCHED = 1, CM_RESOURCE_INTERRUPT_MESSAGE = 2,
    FALSE = 0, TRUE = 1
};
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000du)
#define STATUS_INVALID_DEVICE_STATE ((NTSTATUS)0xc0000184u)
#define STATUS_DEVICE_CONFIGURATION_ERROR ((NTSTATUS)0xc0000182u)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009au)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bbu)
#define NT_SUCCESS(s) ((s) >= 0)
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#ifndef _Use_decl_annotations_
#define _Use_decl_annotations_
#endif
typedef BOOLEAN EVT_WDF_INTERRUPT_ISR(WDFINTERRUPT, ULONG);
typedef NTSTATUS EVT_WDF_INTERRUPT_ENABLE(WDFINTERRUPT, WDFDEVICE);
typedef NTSTATUS EVT_WDF_INTERRUPT_DISABLE(WDFINTERRUPT, WDFDEVICE);
typedef struct {
    EVT_WDF_INTERRUPT_ISR *EvtInterruptIsr;
    EVT_WDF_INTERRUPT_ENABLE *EvtInterruptEnable;
    EVT_WDF_INTERRUPT_DISABLE *EvtInterruptDisable;
    PCM_PARTIAL_RESOURCE_DESCRIPTOR InterruptRaw, InterruptTranslated;
    BOOLEAN PassiveHandling, AutomaticSerialization;
} WDF_INTERRUPT_CONFIG;
typedef struct { size_t contextSize; } WDF_OBJECT_ATTRIBUTES;
typedef struct { ULONG MessageNumber; BOOLEAN MessageSignaled; } WDF_INTERRUPT_INFO;
struct MockInterrupt {
    WDF_INTERRUPT_CONFIG config;
    WDF_INTERRUPT_INFO info;
    void *context;
};
#define WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(t,n) static inline t *n(WDFINTERRUPT object) { return (t *)object->context; }
#define WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(a,t) ((a)->contextSize = sizeof(t))
#define WDF_INTERRUPT_INFO_INIT(i) memset((i), 0, sizeof(*(i)))
static void WDF_INTERRUPT_CONFIG_INIT(WDF_INTERRUPT_CONFIG *config, EVT_WDF_INTERRUPT_ISR *isr,
    void *dpc)
{
    assert(!dpc);
    memset(config, 0, sizeof(*config));
    config->EvtInterruptIsr = isr;
    config->PassiveHandling = TRUE; /* UMDF 2.35 wdfinterrupt.h initializer */
}

static struct {
    struct MockInterrupt objects[20];
    unsigned creates, live, failAt;
    int device;
} framework;

static ULONG WdfCmResourceListGetCount(WDFCMRESLIST resources) { return resources->count; }
static PCM_PARTIAL_RESOURCE_DESCRIPTOR WdfCmResourceListGetDescriptor(WDFCMRESLIST resources, ULONG i)
{
    assert(i < resources->count);
    return i + 1 == resources->missing ? NULL : &resources->items[i];
}
static LONG InterlockedExchange(volatile LONG *p, LONG value)
{
    LONG old = *p;
    *p = value;
    return old;
}
static LONG InterlockedCompareExchange(volatile LONG *p, LONG value, LONG compare)
{
    LONG old = *p;
    if (old == compare) *p = value;
    return old;
}
static void WdfInterruptGetInfo(WDFINTERRUPT object, WDF_INTERRUPT_INFO *info)
{
    assert(object && object->context);
    *info = object->info;
}
static NTSTATUS WdfInterruptCreate(WDFDEVICE device, WDF_INTERRUPT_CONFIG *config,
    WDF_OBJECT_ATTRIBUTES *attributes, WDFINTERRUPT *result)
{
    struct MockInterrupt *object;
    assert(device == &framework.device && result && attributes->contextSize);
    assert(config->EvtInterruptIsr && config->EvtInterruptEnable && config->EvtInterruptDisable);
    assert(config->InterruptRaw && config->InterruptTranslated && config->PassiveHandling);
    if (++framework.creates == framework.failAt) return STATUS_INSUFFICIENT_RESOURCES;
    assert(framework.live < ARRAYSIZE(framework.objects));
    object = &framework.objects[framework.live];
    object->context = calloc(1, attributes->contextSize);
    assert(object->context);
    object->config = *config;
    object->info.MessageNumber = framework.live++;
    object->info.MessageSignaled = TRUE;
    *result = object;
    return STATUS_SUCCESS;
}
/* WDF owns objects created during PrepareHardware; model the framework's
 * release separately from the driver's clearing its per-resource handles. */
static void frameworkRelease(void)
{
    unsigned i;
    for (i = 0; i < framework.live; ++i) free(framework.objects[i].context);
    memset(&framework, 0, sizeof(framework));
}

#include "../../drivers/ax101-umdf/firmware_interrupts.h"

static void assignments(unsigned vectors, List *raw, List *translated)
{
    unsigned i;
    memset(raw, 0, sizeof(*raw));
    assert(vectors + 1 <= ARRAYSIZE(raw->items));
    raw->count = vectors + 1;
    raw->items[0].Type = CmResourceTypeMemory;
    for (i = 1; i < raw->count; ++i) {
        raw->items[i].Type = CmResourceTypeInterrupt;
        raw->items[i].ShareDisposition = CmResourceShareDeviceExclusive;
        raw->items[i].Flags = CM_RESOURCE_INTERRUPT_MESSAGE | CM_RESOURCE_INTERRUPT_LATCHED;
        raw->items[i].u.MessageInterrupt.Raw.MessageCount = 1;
    }
    *translated = *raw;
    /* Only raw descriptors contain MessageCount. These independent CPU
     * vectors must not be interpreted as device MSI-X message numbers. */
    for (i = 1; i < translated->count; ++i) {
        translated->items[i].u.MessageInterrupt.Translated.Level = 7;
        translated->items[i].u.MessageInterrupt.Translated.Vector = 0x90 + i;
    }
}

static void assertReleased(const MARCO_UMDF_INTERRUPTS *state)
{
    unsigned i;
    assert(!state->Count && !MarcoUmdfConnectedBootstrapMask(state));
    for (i = 0; i < ARRAYSIZE(state->Objects); ++i) assert(!state->Objects[i]);
}

static void messageVectors(unsigned vectors, MARCO_UMDF_INTERRUPTS *state)
{
    List raw, translated;
    unsigned i;
    assignments(vectors, &raw, &translated);
    assert(MarcoUmdfPrepareInterrupts(&framework.device, &raw, &translated, state) == STATUS_SUCCESS);
    assert(state->Count == vectors && framework.live == vectors && framework.creates == vectors);
    assert(!MarcoUmdfConnectedBootstrapMask(state));
    for (i = 0; i < vectors; ++i) {
        WDFINTERRUPT object = state->Objects[i];
        assert(object == &framework.objects[i]);
        assert(object->config.InterruptRaw == &raw.items[i + 1]);
        assert(object->config.InterruptTranslated == &translated.items[i + 1]);
        assert(object->config.EvtInterruptEnable(object, &framework.device) == STATUS_SUCCESS);
        assert(!object->config.EvtInterruptIsr(object, i));
    }
    assert(MarcoUmdfConnectedBootstrapMask(state) == (vectors > 1 ? 3u : vectors));
    for (i = vectors; i > 0; --i) {
        WDFINTERRUPT object = state->Objects[i - 1];
        assert(object->config.EvtInterruptDisable(object, &framework.device) == STATUS_SUCCESS);
    }
    assert(!MarcoUmdfConnectedBootstrapMask(state));
    MarcoUmdfReleaseInterrupts(state);
    MarcoUmdfReleaseInterrupts(state);
    assertReleased(state);
    frameworkRelease();
}

static void noObjects(List *raw, List *translated, NTSTATUS expected)
{
    MARCO_UMDF_INTERRUPTS state = {0};
    assert(MarcoUmdfPrepareInterrupts(&framework.device, raw, translated, &state) == expected);
    assert(!framework.creates && !framework.live);
    assertReleased(&state);
    MarcoUmdfReleaseInterrupts(&state);
}

static void checkOtherAssignments(void)
{
    List raw, translated;
    assignments(1, &raw, &translated);
    raw.items[1].Flags = translated.items[1].Flags = 0; /* line interrupt */
    noObjects(&raw, &translated, STATUS_SUCCESS);
    assignments(2, &raw, &translated);
    raw.items[2].Flags = translated.items[2].Flags = 0;
    noObjects(&raw, &translated, STATUS_SUCCESS);
    assignments(1, &raw, &translated);
    raw.items[1].u.MessageInterrupt.Raw.MessageCount = 2; /* one ordinary MSI descriptor */
    noObjects(&raw, &translated, STATUS_SUCCESS);
    assignments(2, &raw, &translated);
    raw.items[2].ShareDisposition = translated.items[2].ShareDisposition = CmResourceShareShared;
    noObjects(&raw, &translated, STATUS_SUCCESS);
    assignments(17, &raw, &translated);
    noObjects(&raw, &translated, STATUS_SUCCESS);

    assignments(2, &raw, &translated);
    --raw.count;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
    assignments(2, &raw, &translated);
    translated.items[2].Type = CmResourceTypeMemory;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
    assignments(2, &raw, &translated);
    translated.items[2].Flags = CM_RESOURCE_INTERRUPT_LATCHED;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
    assignments(2, &raw, &translated);
    translated.items[2].Flags = CM_RESOURCE_INTERRUPT_MESSAGE;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
    assignments(2, &raw, &translated);
    raw.items[2].u.MessageInterrupt.Raw.MessageCount = 0;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
    assignments(2, &raw, &translated);
    raw.missing = 3;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
    raw.missing = 0;
    translated.missing = 2;
    noObjects(&raw, &translated, STATUS_DEVICE_CONFIGURATION_ERROR);
}

static void checkMessageIdentity(void)
{
    MARCO_UMDF_INTERRUPTS state = {0};
    List raw, translated;
    unsigned i;
    assignments(3, &raw, &translated);
    assert(MarcoUmdfPrepareInterrupts(&framework.device, &raw, &translated, &state) == STATUS_SUCCESS);
    framework.objects[0].info.MessageNumber = 1;
    framework.objects[1].info.MessageNumber = 0;
    for (i = 0; i < 3; ++i)
        assert(state.Objects[i]->config.EvtInterruptEnable(state.Objects[i], &framework.device) == STATUS_SUCCESS);
    assert(!MarcoUmdfConnectedBootstrapMask(&state));
    for (i = 0; i < 3; ++i)
        assert(state.Objects[i]->config.EvtInterruptDisable(state.Objects[i], &framework.device) == STATUS_SUCCESS);
    framework.objects[0].info.MessageNumber = 0;
    framework.objects[1].info.MessageNumber = 1;
    framework.objects[1].info.MessageSignaled = FALSE;
    for (i = 0; i < 3; ++i)
        assert(state.Objects[i]->config.EvtInterruptEnable(state.Objects[i], &framework.device) == STATUS_SUCCESS);
    assert(MarcoUmdfConnectedBootstrapMask(&state) == 1);
    for (i = 0; i < 3; ++i)
        assert(state.Objects[i]->config.EvtInterruptDisable(state.Objects[i], &framework.device) == STATUS_SUCCESS);
    MarcoUmdfReleaseInterrupts(&state);
    assertReleased(&state);
    frameworkRelease();
}

static void checkFailedPrepare(void)
{
    MARCO_UMDF_INTERRUPTS state = {0};
    List raw, translated;
    unsigned fail;
    assignments(3, &raw, &translated);
    for (fail = 1; fail <= 3; ++fail) {
        framework.failAt = fail;
        assert(MarcoUmdfPrepareInterrupts(&framework.device, &raw, &translated, &state) ==
            STATUS_INSUFFICIENT_RESOURCES);
        assert(framework.creates == fail && framework.live == fail - 1);
        assertReleased(&state);
        MarcoUmdfReleaseInterrupts(&state);
        frameworkRelease();
        messageVectors(2, &state);
    }
}

int main(void)
{
    MARCO_UMDF_INTERRUPTS state = {0};
    unsigned n;
    for (n = 0; n <= 3; ++n) messageVectors(n, &state);
    messageVectors(16, &state);
    checkOtherAssignments();
    checkMessageIdentity();
    checkFailedPrepare();
    puts("UMDF assigned interrupt pairs, passive delivery state, framework release and re-prepare passed (mock WDF).");
    return 0;
}
