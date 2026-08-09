#pragma once

#ifndef RMT_INSECURE_DEV
#error "Legacy startup gate may only be compiled for RMT_INSECURE_DEV targets"
#endif

#include <windows.h>
#include <shellapi.h>

#include <cwchar>

namespace rmt::insecure_dev {

inline constexpr wchar_t kAcknowledgementFlag[] =
    L"--i-understand-this-is-insecure-dev";

inline bool is_acknowledgement_argument(const wchar_t* argument) {
    return argument != nullptr &&
           std::wcscmp(argument, kAcknowledgementFlag) == 0;
}

inline bool command_line_is_acknowledged() {
    int argument_count = 0;
    LPWSTR* arguments = CommandLineToArgvW(GetCommandLineW(), &argument_count);
    if (arguments == nullptr) {
        return false;
    }

    bool acknowledged = false;
    for (int index = 1; index < argument_count; ++index) {
        if (is_acknowledgement_argument(arguments[index])) {
            acknowledged = true;
            break;
        }
    }
    LocalFree(arguments);
    return acknowledged;
}

inline bool require_startup_acknowledgement(const wchar_t* product_name) {
    if (command_line_is_acknowledged()) {
        return true;
    }

    wchar_t message[640] = {};
    _snwprintf_s(
        message,
        _countof(message),
        _TRUNCATE,
        L"%ls is a Legacy plaintext development program. It is not safe for "
        L"public or production networks.\n\nTo start it, pass the exact flag:\n%ls",
        product_name,
        kAcknowledgementFlag);
    MessageBoxW(nullptr,
                message,
                L"INSECURE-DEV startup blocked",
                MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
    return false;
}

}  // namespace rmt::insecure_dev
