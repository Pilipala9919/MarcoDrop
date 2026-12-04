/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include <bcrypt.h>

enum { MarcoUmdfFirmwareBytes = 1530736 };

static void MarcoFreeUmdfFirmware(UCHAR *image)
{
    if (image) HeapFree(GetProcessHeap(), 0, image);
}

/* This module's image path supplies the directory. No path comes from a
 * process working directory, device property, request or environment variable. */
static NTSTATUS MarcoOpenUmdfFirmware(HANDLE *file)
{
    static const WCHAR leaf[] = L"iwlwifi-so-a0-hr-b0-89.ucode";
    enum { PathChars = 32768 };
    HMODULE module = NULL;
    WCHAR *path;
    DWORD count;
    NTSTATUS status;
    *file = INVALID_HANDLE_VALUE;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, leaf, &module))
        return NTSTATUS_FROM_WIN32(GetLastError());
    path = HeapAlloc(GetProcessHeap(), 0, PathChars * sizeof(WCHAR));
    if (!path) return STATUS_INSUFFICIENT_RESOURCES;
    count = GetModuleFileNameW(module, path, PathChars);
    if (!count) {
        status = NTSTATUS_FROM_WIN32(GetLastError());
    } else if (count >= PathChars) {
        status = STATUS_NAME_TOO_LONG;
    } else {
        while (count && path[count - 1] != L'\\') --count;
        if (!count) status = STATUS_OBJECT_PATH_SYNTAX_BAD;
        else if (count > PathChars - ARRAYSIZE(leaf)) status = STATUS_NAME_TOO_LONG;
        else {
            CopyMemory(path + count, leaf, sizeof(leaf));
            *file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            status = *file == INVALID_HANDLE_VALUE ? NTSTATUS_FROM_WIN32(GetLastError()) : STATUS_SUCCESS;
        }
    }
    HeapFree(GetProcessHeap(), 0, path);
    return status;
}

static NTSTATUS MarcoReadUmdfFirmware(UCHAR **image)
{
    /* Matches the pinned API 89 image consumed by the KMDF driver. */
    static const UCHAR expected[32] = {
        0xac,0x87,0x44,0x41,0x45,0x35,0xed,0xa6,0x90,0xad,0xec,0x05,0xea,0x81,0x2d,0xe1,
        0x5d,0xea,0xae,0xb9,0xae,0xd5,0x75,0x50,0x6a,0x92,0x68,0x41,0x9a,0x0e,0x01,0x58
    };
    HANDLE file;
    FILE_ATTRIBUTE_TAG_INFO info;
    LARGE_INTEGER length;
    UCHAR digest[sizeof(expected)], tail;
    UCHAR *data = NULL;
    DWORD actual;
    NTSTATUS status;
    if (!image) return STATUS_INVALID_PARAMETER;
    *image = NULL;
    status = MarcoOpenUmdfFirmware(&file);
    if (!NT_SUCCESS(status)) return status;
    status = STATUS_INVALID_IMAGE_FORMAT;
    if (GetFileType(file) != FILE_TYPE_DISK) goto done;
    if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &info, sizeof(info)) ||
        !GetFileSizeEx(file, &length)) {
        status = NTSTATUS_FROM_WIN32(GetLastError());
        goto done;
    }
    if ((info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) ||
        length.QuadPart != MarcoUmdfFirmwareBytes) goto done;
    data = HeapAlloc(GetProcessHeap(), 0, MarcoUmdfFirmwareBytes);
    if (!data) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto done;
    }
    if (!ReadFile(file, data, MarcoUmdfFirmwareBytes, &actual, NULL)) {
        status = NTSTATUS_FROM_WIN32(GetLastError());
        goto done;
    }
    if (actual != MarcoUmdfFirmwareBytes) goto done;
    if (!ReadFile(file, &tail, 1, &actual, NULL)) {
        status = NTSTATUS_FROM_WIN32(GetLastError());
        goto done;
    }
    if (actual != 0) goto done;
    status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, data, MarcoUmdfFirmwareBytes, digest, sizeof(digest));
    if (NT_SUCCESS(status)) {
        if (memcmp(expected, digest, sizeof(digest)) != 0) status = STATUS_INVALID_IMAGE_HASH;
        else {
            *image = data;
            data = NULL;
        }
    }
done:
    CloseHandle(file);
    MarcoFreeUmdfFirmware(data);
    return status;
}
