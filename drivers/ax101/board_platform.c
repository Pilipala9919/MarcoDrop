/* SPDX-License-Identifier: GPL-3.0-only */
#include "board_platform.h"
#include <acpiioct.h>

/* ACPI and UEFI inputs used by Intel v6.12 fw/{regulatory,acpi,uefi}.c.
 * All inputs are fixed and local to this device. No ACPI method name, GUID,
 * variable name or firmware value can be supplied by a client. */
static NTSTATUS AcpiRequest(WDFIOTARGET target, ULONG code, void *in, ULONG inLength,
    void *out, ULONG outLength, ULONG_PTR *bytes)
{
    WDF_MEMORY_DESCRIPTOR input, output;
    WDF_REQUEST_SEND_OPTIONS options;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&input, in, inLength);
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&output, out, outLength);
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_SEC(1));
    *bytes = 0;
    return WdfIoTargetSendIoctlSynchronously(target, NULL, code, &input, &output, &options, bytes);
}

/* Unfiltered Windows enumeration returns only devices. Filtered enumeration
 * also returns named objects, including named packages rather than methods.
 * A positive _ADR control proves this target supports the filter before a
 * successful empty result is accepted as evidence of absence. Do not treat
 * an ACPI evaluation error as proof that a board has no power overrides. */
typedef struct _MARCO_ACPI_NODE { ULONG Length; CHAR Path[256]; } MARCO_ACPI_NODE;

static NTSTATUS NamedObject(WDFIOTARGET target, const char name[4], MARCO_ACPI_NODE *node, BOOLEAN *found)
{
    union { ULONG align; UCHAR bytes[FIELD_OFFSET(ACPI_ENUM_CHILDREN_INPUT_BUFFER, Name) + 8]; } in = {0};
    union { ULONG align; UCHAR bytes[1024]; } out = {0};
    PACPI_ENUM_CHILDREN_INPUT_BUFFER input = (PACPI_ENUM_CHILDREN_INPUT_BUFFER)in.bytes;
    const ACPI_ENUM_CHILDREN_OUTPUT_BUFFER *output = (const ACPI_ENUM_CHILDREN_OUTPUT_BUFFER *)out.bytes;
    ULONG index, offset = FIELD_OFFSET(ACPI_ENUM_CHILDREN_OUTPUT_BUFFER, Children);
    const char *echo = NULL;
    ULONG echoLength = 0;
    ULONG_PTR received;
    NTSTATUS status;
    *found = FALSE;
    input->Signature = ACPI_ENUM_CHILDREN_INPUT_BUFFER_SIGNATURE;
    input->Flags = ENUM_CHILDREN_IMMEDIATE_ONLY | ENUM_CHILDREN_NAME_IS_FILTER;
    input->NameLength = 5;
    RtlCopyMemory(input->Name, name, 4);
    status = AcpiRequest(target, IOCTL_ACPI_ENUM_CHILDREN, input,
        FIELD_OFFSET(ACPI_ENUM_CHILDREN_INPUT_BUFFER, Name) + 5, out.bytes, sizeof(out.bytes), &received);
    if (status != STATUS_SUCCESS) return status;
    if (received < offset || received > sizeof(out.bytes) ||
        output->Signature != ACPI_ENUM_CHILDREN_OUTPUT_BUFFER_SIGNATURE) return STATUS_DEVICE_PROTOCOL_ERROR;
    for (index = 0; index < output->NumberOfChildren; ++index) {
        PACPI_ENUM_CHILD child;
        ULONG size, n;
        if (received - offset < FIELD_OFFSET(ACPI_ENUM_CHILD, Name)) return STATUS_DEVICE_PROTOCOL_ERROR;
        child = (PACPI_ENUM_CHILD)(out.bytes + offset);
        size = child->NameLength;
        if (size < 2 || size > received - offset - FIELD_OFFSET(ACPI_ENUM_CHILD, Name) ||
            child->Name[size-1] != 0) return STATUS_DEVICE_PROTOCOL_ERROR;
        for (n = 0; n < size - 1; ++n) if (!child->Name[n]) return STATUS_DEVICE_PROTOCOL_ERROR;
        if (size >= 8 && child->Name[0] == '\\' && child->Name[size-6] == '.' &&
            RtlCompareMemory(child->Name + size - 5, name, 4) == 4) {
            ULONG prefix = size - 6;
            if (*found || prefix >= sizeof(node->Path)) return STATUS_DEVICE_PROTOCOL_ERROR;
            if (!node->Length && RtlCompareMemory(name,"_ADR",4) == 4) {
                RtlCopyMemory(node->Path,child->Name,prefix); node->Length = prefix;
            }
            if (prefix != node->Length || RtlCompareMemory(child->Name,node->Path,prefix) != prefix)
                return STATUS_DEVICE_PROTOCOL_ERROR;
            *found = TRUE;
        } else if (!index && child->Name[0] == '\\') {
            /* Some stacks include the device first even when filtering.
             * Compare its complete name to the positive-control parent. */
            echo = child->Name; echoLength = size - 1;
        } else return STATUS_DEVICE_PROTOCOL_ERROR;
        offset += FIELD_OFFSET(ACPI_ENUM_CHILD, Name) + size;
    }
    if (echo && (echoLength != node->Length || RtlCompareMemory(echo,node->Path,echoLength) != echoLength))
        return STATUS_DEVICE_PROTOCOL_ERROR;
    return offset == received ? STATUS_SUCCESS : STATUS_DEVICE_PROTOCOL_ERROR;
}

/* Function zero only asks which functions this fixed Intel regulatory _DSM
 * supports. A generic Windows device _DSM may have no functions for this
 * UUID. Never execute an undocumented function or any config-setting call. */
static NTSTATUS CheckIntelDsm(WDFIOTARGET target)
{
    const GUID wifi = {0xf21202bf,0x8f78,0x4dc6,{0xa5,0xb3,0x1f,0x73,0x8e,0x28,0x5a,0xde}};
    union { ULONG align; UCHAR bytes[96]; } in = {0}, out = {0};
    PACPI_EVAL_INPUT_BUFFER_COMPLEX input = (PACPI_EVAL_INPUT_BUFFER_COMPLEX)in.bytes;
    PACPI_EVAL_OUTPUT_BUFFER output = (PACPI_EVAL_OUTPUT_BUFFER)out.bytes;
    PACPI_METHOD_ARGUMENT arg = input->Argument;
    ULONG i, length;
    ULONG_PTR received;
    NTSTATUS status;
    input->Signature = ACPI_EVAL_INPUT_BUFFER_COMPLEX_SIGNATURE;
    RtlCopyMemory(input->MethodName, "_DSM", 4);
    input->ArgumentCount = 4;
    arg->Type = ACPI_METHOD_ARGUMENT_BUFFER; arg->DataLength = sizeof(wifi);
    RtlCopyMemory(arg->Data, &wifi, sizeof(wifi));
    arg = ACPI_METHOD_NEXT_ARGUMENT(arg);
    for (i = 0; i < 2; ++i) {
        arg->Type = ACPI_METHOD_ARGUMENT_INTEGER; arg->DataLength = sizeof(ULONG);
        arg = ACPI_METHOD_NEXT_ARGUMENT(arg);
    }
    arg->Type = ACPI_METHOD_ARGUMENT_PACKAGE;
    length = (ULONG)((PUCHAR)ACPI_METHOD_NEXT_ARGUMENT(arg) - in.bytes);
    input->Size = length - FIELD_OFFSET(ACPI_EVAL_INPUT_BUFFER_COMPLEX, Argument);
    status = AcpiRequest(target, IOCTL_ACPI_EVAL_METHOD, input, length, out.bytes, sizeof(out.bytes), &received);
    if (status != STATUS_SUCCESS) return status;
    if (received < sizeof(ACPI_EVAL_OUTPUT_BUFFER) || received > sizeof(out.bytes) ||
        output->Signature != ACPI_EVAL_OUTPUT_BUFFER_SIGNATURE || output->Length != received ||
        output->Count != 1) return STATUS_DEVICE_PROTOCOL_ERROR;
    arg = output->Argument;
    if (arg->Type != ACPI_METHOD_ARGUMENT_BUFFER || !arg->DataLength ||
        ACPI_METHOD_ARGUMENT_LENGTH_FROM_ARGUMENT(arg) != received - FIELD_OFFSET(ACPI_EVAL_OUTPUT_BUFFER, Argument))
        return STATUS_DEVICE_PROTOCOL_ERROR;
    if (arg->Data[0] & 0xfe) return STATUS_NOT_SUPPORTED;
    for (i = 1; i < arg->DataLength; ++i) if (arg->Data[i]) return STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}

static NTSTATUS RequireAbsentVariable(PCWSTR variable)
{
    GUID vendor = {0x92daaf2f,0xc02b,0x455b,{0xb2,0xec,0xf5,0xa3,0x59,0x4f,0x4a,0xea}};
    UNICODE_STRING name;
    ULONG size = 0;
    NTSTATUS status;
    RtlInitUnicodeString(&name, variable);
    status = ExGetFirmwareEnvironmentVariable(&name, &vendor, NULL, &size, NULL);
    if (status == STATUS_SUCCESS || status == STATUS_BUFFER_TOO_SMALL) return STATUS_NOT_SUPPORTED;
    return status == STATUS_VARIABLE_NOT_FOUND ? STATUS_SUCCESS : status;
}

_Use_decl_annotations_
NTSTATUS MarcoCheckEmptyPnvm(BOOLEAN hasOemSku)
{
    /* The exact pinned linux-firmware commit has no so-a0-hr-b0.pnvm.
     * Intel fw/pnvm.c tries an OEM-signed variable for a non-Intel SKU,
     * then looks for reduced power for all nonempty SKUs. Never skip an
     * unreadable or nonempty table, nor load a similarly named GF image. */
    NTSTATUS status = STATUS_SUCCESS;
    if (hasOemSku) status = RequireAbsentVariable(L"UefiCnvWlanOemSignedPnvm");
    if (status != STATUS_SUCCESS) return status;
    return RequireAbsentVariable(L"UefiCnvWlanReducedPower");
}

_Use_decl_annotations_
NTSTATUS MarcoCheckBoardPlatform(WDFDEVICE device)
{
    static const char objects[][5] = {"WRDS","EWRD","WGDS","WRDD","SPLC","PPAG","WTAS","WPFC","ECKV"};
    static PCWSTR const variables[] = {
        L"UefiCnvWlanReducedPower", L"UefiCnvWlanSarGeoOffsetMapping", L"CnvUefiWlanUATS",
        L"UefiCnvWlanWRDS", L"UefiCnvWlanEWRD", L"UefiCnvWlanWGDS", L"UefiCnvWlanPPAG",
        L"UefiCnvWlanWTAS", L"UefiCnvWlanSPLC", L"UefiCnvWlanWRDD", L"UefiCnvWlanECKV",
        L"UefiCnvWlanGeneralCfg"
    };
    WDFIOTARGET target = WdfDeviceGetIoTarget(device);
    MARCO_ACPI_NODE node = {0};
    BOOLEAN found;
    ULONG i;
    NTSTATUS status = NamedObject(target, "_ADR", &node, &found);
    if (status != STATUS_SUCCESS) return status;
    if (!found) return STATUS_DEVICE_CONFIGURATION_ERROR;
    for (i = 0; i < RTL_NUMBER_OF(objects); ++i) {
        status = NamedObject(target, objects[i], &node, &found);
        if (status != STATUS_SUCCESS) return status;
        if (found) return STATUS_NOT_SUPPORTED;
    }
    status = NamedObject(target, "_DSM", &node, &found);
    if (status != STATUS_SUCCESS) return status;
    if (found && (status = CheckIntelDsm(target)) != STATUS_SUCCESS) return status;
    for (i = 0; i < RTL_NUMBER_OF(variables); ++i) {
        status = RequireAbsentVariable(variables[i]);
        if (status != STATUS_SUCCESS) return status;
    }
    return STATUS_SUCCESS;
}
