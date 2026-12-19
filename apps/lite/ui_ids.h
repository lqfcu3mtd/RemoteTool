#pragma once

namespace rmt::lite::ui {

// Stable direct child IDs shared by the Win32 windows and the UI smoke test.
enum ControlId : int {
    kPort = 101,        // EDIT
    kStart = 102,       // BUTTON, toggles between start and stop
    kStatus = 103,      // STATIC, last status or error
    kSites = 104,       // COMBOBOX, company only
    kName = 105,        // EDIT, site name (E) or local alias (M)
    kSaveName = 106,
    kDigits = 107,      // STATIC, six digits only while comparing
    kConfirm = 108,
    kDisconnect = 109,
    kPhase = 110,       // STATIC
    kMappings = 111,    // LISTBOX, one item per mapping, oldest first
    kSelected = 112,    // STATIC, details for selected mapping
    kRevoke = 113,
    kTargets = 201,     // EDIT, comma-separated target ports, e.g. 22,443
    kLocals = 202,      // EDIT, optional corresponding local ports, 0 = auto
    kReason = 203,      // EDIT
    kSubmit = 204,
    kOnce = 301,
    kRemember = 302,
    kReject = 303,
    kReuse = 304,       // BUTTON, BS_AUTOCHECKBOX
    kRemembered = 305,  // COMBOBOX, remembered target ports
    kForget = 306,
    kApproveNew = 307,  // BUTTON, unchecked until kEnableNew is confirmed
    kEnableNew = 308,   // Inline confirmation, current E session only
    kCancelNew = 309,
};

}  // namespace rmt::lite::ui
