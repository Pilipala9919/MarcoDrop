/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <ntddk.h>
#include <wdf.h>

/* STATUS_SUCCESS is the base board profile: the ACPI namespace for this
 * device and Intel's UEFI policy names have been checked. No override may
 * be ignored. Errors and unsupported non-default profiles keep TX closed. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoCheckBoardPlatform(WDFDEVICE device);

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MarcoCheckEmptyPnvm(BOOLEAN hasOemSku);
