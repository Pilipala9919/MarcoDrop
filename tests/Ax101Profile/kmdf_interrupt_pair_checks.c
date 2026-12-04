/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the production KMDF prepare/enable/arm paths using only host memory. */
#include "../../drivers/ax101/ax_interrupt.h"
#include <assert.h>
#include <stdio.h>

#ifdef NDEBUG
#error These regression checks require assertions.
#endif

const WDFFUNC *WdfFunctions;
PWDF_DRIVER_GLOBALS WdfDriverGlobals;
BOOLEAN WdfClientVersionHigherThanFramework;
ULONG WdfStructureCount;
WDF_STRUCT_INFO WdfStructures;

static ULONG testRegisters[MarcoIrqBarBytes / sizeof(ULONG)];
static ULONG registerReads, registerWrites;
static WDF_INTERRUPT_INFO information[MarcoIrqVectorCount];
static MARCO_AX101_IRQ testIrq;
typedef struct {
    ULONG count;
    CM_PARTIAL_RESOURCE_DESCRIPTOR entries[3];
} ResourceList;

static void getInfo(WDFINTERRUPT object, WDF_INTERRUPT_INFO *info)
{
    unsigned i;
    assert(info->Size == sizeof(*info));
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        if (object == testIrq.Vectors[i]) {
            *info = information[i];
            return;
        }
    }
    assert(0);
}

static ULONG readRegister(PULONG reg)
{
    ++registerReads;
    return *reg;
}

#undef WDF_DECLARE_CONTEXT_TYPE_WITH_NAME
#define WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(type, name) \
    static inline type *name(WDFINTERRUPT object) { return (type *)object; }
#undef WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE
#define WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(attributes, type) WDF_OBJECT_ATTRIBUTES_INIT(attributes)
#define WdfCmResourceListGetCount(list) (((ResourceList *)(list))->count)
#define WdfCmResourceListGetDescriptor(list, i) (&((ResourceList *)(list))->entries[i])
#define WdfInterruptGetInfo getInfo
#define WdfInterruptSynchronize(object, callback, context) callback(object, context)
#define READ_REGISTER_ULONG readRegister
#define WRITE_REGISTER_ULONG(ptr, value) (++registerWrites, *(ptr) = (value))
#define WRITE_REGISTER_UCHAR(ptr, value) (++registerWrites, *(ptr) = (value))
#undef KeQueryInterruptTime
#define KeQueryInterruptTime() (0ULL)
#define KeClearEvent(e) ((void)(e))
#define KeSetEvent(e, i, w) ((void)(e), (void)(i), (void)(w))
#define KeInitializeEvent(e, t, b) ((void)(e), (void)(t), (void)(b))
#define KeWaitForSingleObject(e, r, m, a, t) ((void)(e), (void)(r), (void)(m), (void)(a), (void)(t), STATUS_TIMEOUT)
#include "../../drivers/ax101/ax_interrupt.c"

static MARCO_IRQ_VECTOR objects[MarcoIrqVectorCount];
static ResourceList raw, translated;

static void reset(void)
{
    unsigned i;
    memset(&testIrq, 0, sizeof(testIrq));
    memset(testRegisters, 0, sizeof(testRegisters));
    memset(objects, 0, sizeof(objects));
    memset(information, 0, sizeof(information));
    memset(&raw, 0, sizeof(raw));
    raw.count = MarcoIrqVectorCount;
    translated = raw;
    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        CM_PARTIAL_RESOURCE_DESCRIPTOR *r = &raw.entries[i];
        r->Type = CmResourceTypeInterrupt;
        r->Flags = CM_RESOURCE_INTERRUPT_MESSAGE | CM_RESOURCE_INTERRUPT_LATCHED;
        r->ShareDisposition = CmResourceShareDeviceExclusive;
        r->u.MessageInterrupt.Raw.MessageCount = 1;
        translated.entries[i] = *r;
        /* System interrupt vectors and hardware message numbers are distinct. */
        translated.entries[i].u.MessageInterrupt.Translated.Vector = 70 - i;
        testIrq.Vectors[i] = (WDFINTERRUPT)&objects[i];
        objects[i].State = &testIrq;
        objects[i].Index = i;
        WDF_INTERRUPT_INFO_INIT(&information[i]);
        information[i].MessageSignaled = TRUE;
        information[i].MessageNumber = i;
        information[i].Vector = 70 - i;
        information[i].ShareDisposition = CmResourceShareDeviceExclusive;
        assert(MarcoIrqEnabled(testIrq.Vectors[i], NULL) == STATUS_SUCCESS);
    }
    registerReads = registerWrites = 0;
}

static BOOLEAN prepare(void)
{
    return MarcoIrqPrepare(&testIrq, (WDFCMRESLIST)&raw, (WDFCMRESLIST)&translated, (PUCHAR)testRegisters, sizeof(testRegisters));
}

static void reject(void)
{
    assert(!MarcoIrqBootPairConnected(&testIrq));
    assert(!NT_SUCCESS(MarcoIrqArm(&testIrq)));
    assert(!registerReads && !registerWrites && !testIrq.Active && !objects[0].Armed && !objects[1].Armed);
}

int main(void)
{
    unsigned i;
    reset();
    assert(prepare() && MarcoIrqBootPairConnected(&testIrq) && !registerReads && !registerWrites);
    assert(MarcoIrqArm(&testIrq) == STATUS_SUCCESS && objects[0].Armed && objects[1].Armed);
    assert(registerReads && registerWrites);
    MarcoIrqDisarm(&testIrq);
    assert(!testIrq.Active && !objects[0].Armed && !objects[1].Armed);

    for (i = 0; i < MarcoIrqVectorCount; ++i) {
        reset(); raw.entries[i].ShareDisposition = CmResourceShareShared; assert(!prepare()); reject();
        reset(); translated.entries[i].ShareDisposition = CmResourceShareShared; assert(!prepare()); reject();
        reset(); assert(prepare()); information[i].ShareDisposition = CmResourceShareShared; reject();
        reset(); assert(prepare()); information[i].MessageSignaled = FALSE; reject();
        reset(); assert(prepare()); information[i].MessageNumber = !i; reject();
        reset(); assert(prepare()); testIrq.Vectors[i] = NULL; reject();
        reset(); assert(prepare()); assert(MarcoIrqDisabled(testIrq.Vectors[i], NULL) == STATUS_SUCCESS); reject();
    }
    reset(); raw.count = translated.count = 1; assert(!prepare()); reject();
    reset(); assert(prepare()); information[0].MessageNumber = 1; information[1].MessageNumber = 0; reject();
    reset(); assert(prepare()); testIrq.Vectors[1] = testIrq.Vectors[0]; reject();
    puts("KMDF assigned/connected message-pair checks passed (mock WDF, host-memory registers only).");
    return 0;
}
