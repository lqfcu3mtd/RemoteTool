#include <windows.h>
#include <commctrl.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "model.h"
#include "ui_ids.h"

namespace rmt::lite::ui {
namespace {

constexpr bool kCompany = RMT_LITE_COMPANY != 0;
constexpr auto kClass = kCompany ? L"RemoteToolLiteM" : L"RemoteToolLiteE";
constexpr auto kTitle = kCompany ? L"RemoteM Lite" : L"RemoteE Lite";
constexpr UINT_PTR kPump = 1;
constexpr int kCollapse = 401;
constexpr int kMinWidth = 620;
constexpr int kMinHeight = 568;
constexpr COLORREF kInk = RGB(25, 42, 63);
constexpr COLORREF kMuted = RGB(80, 99, 119);
constexpr COLORREF kPaper = RGB(255, 255, 255);
constexpr COLORREF kSoft = RGB(242, 246, 251);
constexpr COLORREF kBorder = RGB(208, 219, 232);
constexpr COLORREF kDanger = RGB(166, 45, 33);
constexpr COLORREF kGreen = RGB(0, 108, 88);
constexpr COLORREF kAccent = kCompany ? RGB(26, 92, 182) : kGreen;
constexpr COLORREF kTint = kCompany ? RGB(236, 244, 255) : RGB(230, 248, 244);

struct DeleteGdi {
    void operator()(HGDIOBJ object) const noexcept { DeleteObject(object); }
};
using Font = std::unique_ptr<std::remove_pointer_t<HFONT>, DeleteGdi>;

std::wstring get_text(HWND control) {
    const int length = GetWindowTextLengthW(control);
    std::wstring result(static_cast<std::size_t>(length) + 1, L'\0');
    const int count = GetWindowTextW(control, result.data(), length + 1);
    result.resize(static_cast<std::size_t>(count));
    return result;
}

std::wstring_view trim(std::wstring_view text) {
    const auto first = text.find_first_not_of(L" \t");
    if (first == std::wstring_view::npos) return {};
    return text.substr(first, text.find_last_not_of(L" \t") - first + 1);
}

int parse_port(std::wstring_view text) {
    text = trim(text);
    if (text.empty() || text.size() > 5) return -1;
    int value = 0;
    for (const auto ch : text) {
        if (ch < L'0' || ch > L'9') return -1;
        value = 10 * value + (ch - L'0');
    }
    return value <= 65535 ? value : -1;
}

std::vector<int> ports(std::wstring_view text, bool allow_zero) {
    std::vector<int> result;
    for (;;) {
        const auto pos = text.find_first_of(L",，");
        const int value = parse_port(text.substr(0, pos));
        if (value < (allow_zero ? 0 : 1) || result.size() >= 8) return {};
        result.push_back(value);
        if (pos == std::wstring_view::npos) return result;
        text.remove_prefix(pos + 1);
    }
}

const wchar_t* phase_text(Phase phase) {
    switch (phase) {
    case Phase::Connecting: return L"连接中";
    case Phase::Compare: return L"核对数字";
    case Phase::Waiting: return L"等待对方确认";
    case Phase::Online: return L"已连接";
    }
    return L"未知状态";
}

const wchar_t* stage_text(Stage stage) {
    switch (stage) {
    case Stage::Pending: return L"待审批";
    case Stage::Starting: return L"启动中";
    case Stage::Active: return L"已授权";
    case Stage::Rejected: return L"已拒绝";
    case Stage::Stopped: return L"已停止";
    case Stage::Failed: return L"失败";
    }
    return L"未知状态";
}

std::wstring endpoint(int port) {
    return port > 0 ? L"127.0.0.1:" + std::to_wstring(port) : L"自动";
}

struct Draft {
    std::wstring alias;
    std::wstring targets;
    std::wstring locals;
    std::wstring reason;
    std::uint32_t selected = 0;
};

// The window owns all HWND children. The model is driven exclusively by its
// message loop. No callback retains a window pointer beyond WM_NCDESTROY.
class Window {
public:
    int run(HINSTANCE instance, int show);

private:
    static LRESULT CALLBACK procedure(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    LRESULT dispatch(UINT msg, WPARAM wp, LPARAM lp);
    void init();
    void layout();
    void paint(HDC dc) const;
    void draw(const DRAWITEMSTRUCT& item) const;
    void refresh(std::uint32_t requested_site = 0);
    void selection();
    void command(int id, int notification);
    std::wstring submit();
    const Site* current() const;
    const Mapping* selected() const;
    void set_list(const std::vector<std::wstring>& entries, int id, int pick);
    void add(int id, const wchar_t* type, const wchar_t* text, DWORD style, HFONT font = nullptr);
    void edit(int id, const wchar_t* cue, int limit);
    void button(int id, const wchar_t* text);
    void put(int id, int x, int y, int width, int height) const;
    void enable(int id, bool state) const;
    void label(HDC dc, const std::wstring& text, RECT r, HFONT font, COLORREF color,
               UINT align = DT_LEFT) const;
    void set(int id, const std::wstring& value) const;
    void fill(HDC dc, RECT r, COLORREF color) const;
    RECT rect(int x, int y, int width, int height) const;
    int px(int value) const { return MulDiv(value, dpi_, 96); }
    HWND child(int id) const { return GetDlgItem(hwnd_, id); }
    std::wstring read(int id) const { return get_text(child(id)); }
    int table_top() const { return kCompany && !collapsed_ ? 334 : 201; }
    int table_bottom() const { return height_ - (kCompany ? 91 : 218); }

    HWND hwnd_ = nullptr;
    Model model_{kCompany};
    View view_;
    int dpi_ = 96;
    int width_ = 0;
    int height_ = 0;
    Font normal_, bold_, heading_, numbers_;
    std::uint32_t site_id_ = 0;
    std::uint32_t pending_approval_site_ = 0;
    ULONGLONG approval_deadline_ = 0;
    std::map<std::uint32_t, Draft> drafts_;
    bool collapsed_ = false;
    bool initialized_ = false;
    bool refreshing_ = false;
    std::wstring error_;
};

void Window::add(int id, const wchar_t* type, const wchar_t* text, DWORD style, HFONT font) {
    const HWND control = CreateWindowExW(0, type, text, WS_CHILD | WS_VISIBLE | style,
        0, 0, 0, 0, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        GetModuleHandleW(nullptr), nullptr);
    if (!control) throw std::runtime_error("control initialization");
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : normal_.get()), FALSE);
}

void Window::edit(int id, const wchar_t* cue, int limit) {
    add(id, L"EDIT", L"", WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL);
    SendMessageW(child(id), EM_SETLIMITTEXT, static_cast<WPARAM>(limit), 0);
    SendMessageW(child(id), EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cue));
    SendMessageW(child(id), EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                 MAKELPARAM(px(6), px(6)));
}

void Window::button(int id, const wchar_t* text) {
    add(id, L"BUTTON", text, BS_OWNERDRAW | WS_TABSTOP);
}

void Window::init() {
    const auto make_font = [this](int size, int weight, const wchar_t* face) {
        Font result(CreateFontW(-px(size), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH, face));
        if (!result) throw std::runtime_error("font initialization");
        return result;
    };
    normal_ = make_font(14, FW_NORMAL, L"Microsoft YaHei UI");
    bold_ = make_font(14, FW_SEMIBOLD, L"Microsoft YaHei UI");
    heading_ = make_font(20, FW_SEMIBOLD, L"Microsoft YaHei UI");
    numbers_ = make_font(25, FW_BOLD, L"Consolas");
    edit(kPort, L"端口", 6);
    set(kPort, L"47321");
    button(kStart, kCompany ? L"开始监听" : L"连接公司端");
    constexpr DWORD combo = WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST;
    constexpr DWORD caption = SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS;
    add(kPhase, L"STATIC", L"", caption, bold_.get());
    if (kCompany) add(kSites, L"COMBOBOX", L"", combo);
    edit(kName, kCompany ? L"留空使用现场名" : L"留空恢复主机名", 65);
    button(kSaveName, kCompany ? L"保存备注" : L"保存名称");
    add(kDigits, L"STATIC", L"", SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX, numbers_.get());
    button(kConfirm, L"数字一致");
    button(kDisconnect, L"断开");
    if (kCompany) {
        button(kCollapse, L"收起");
        edit(kTargets, L"例如 22,443", 96);
        edit(kLocals, L"留空自动分配", 96);
        edit(kReason, L"简述本次访问用途", 161);
        button(kSubmit, L"下发申请");
    }
    add(kMappings, L"LISTBOX", L"", WS_BORDER | WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY |
        LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT);
    SendMessageW(child(kMappings), LB_SETITEMHEIGHT, 0, px(32));
    add(kSelected, L"STATIC", L"", caption);
    if (!kCompany) {
        button(kReject, L"拒绝");
        button(kOnce, L"仅本次");
        button(kRemember, L"同意并记住");
    }
    button(kRevoke, L"停止映射");
    if (!kCompany) {
        add(kReuse, L"BUTTON", L"自动授权已批准的目标", BS_AUTOCHECKBOX | WS_TABSTOP);
        add(kRemembered, L"COMBOBOX", L"", combo);
        button(kForget, L"撤销授权");
        add(kApproveNew, L"BUTTON", L"自动审批新本机端口", BS_AUTOCHECKBOX | WS_TABSTOP);
        button(kCancelNew, L"取消");
        button(kEnableNew, L"确认开启");
    }
    add(kStatus, L"STATIC", L"", caption);
    initialized_ = true;
    layout();
    refresh();
    if (!SetTimer(hwnd_, kPump, 15, nullptr)) throw std::runtime_error("timer initialization");
}

void Window::put(int id, int x, int y, int width, int height) const {
    MoveWindow(child(id), px(x), px(y), px(width), px(height), TRUE);
}

void Window::layout() {
    if (!initialized_ || IsIconic(hwnd_)) return;
    RECT area{};
    GetClientRect(hwnd_, &area);
    width_ = MulDiv(area.right, 96, dpi_);
    height_ = MulDiv(area.bottom, 96, dpi_);
    const int w = width_;
    const int h = height_;
    put(kPort, 103, 68, 85, 28);
    put(kStart, 198, 66, 116, 31);
    put(kPhase, 333, 66, w - 353, 31);
    if (kCompany) put(kSites, 103, 111, (w - 230) / 2, 265);
    const int name_x = kCompany ? 113 + (w - 230) / 2 : 103;
    put(kName, name_x, 110, w - name_x - 124, 28);
    put(kSaveName, w - 114, 108, 94, 31);
    put(kDigits, 100, 150, 109, 33);
    put(kConfirm, 221, 150, 108, 33);
    put(kDisconnect, w - 115, 150, 95, 33);
    if (kCompany) {
        put(kCollapse, w - 94, 201, 74, 28);
        for (int id : {kTargets, kLocals, kReason, kSubmit}) {
            ShowWindow(child(id), collapsed_ ? SW_HIDE : SW_SHOWNA);
        }
        const int half = w / 2;
        put(kTargets, 103, 238, half - 112, 28);
        put(kLocals, half + 100, 238, w - half - 120, 28);
        put(kReason, 103, 279, w - 248, 28);
        put(kSubmit, w - 133, 277, 113, 32);
    }
    const int y = table_top();
    put(kMappings, 20, y + 53, w - 40, table_bottom() - y - 53);
    put(kSelected, 20, table_bottom() + 6, w - 167, 31);
    put(kRevoke, w - 133, table_bottom() + 5, 113, 32);
    if (!kCompany) {
        put(kReject, 20, h - 174, 80, 31);
        put(kOnce, 109, h - 174, 96, 31);
        put(kRemember, 214, h - 174, 125, 31);
        put(kReuse, 20, h - 124, 212, 31);
        put(kRemembered, 242, h - 121, w - 387, 188);
        put(kForget, w - 133, h - 124, 113, 31);
        put(kApproveNew, 20, h - 83, 212, 31);
        put(kCancelNew, w - 223, h - 83, 80, 31);
        put(kEnableNew, w - 133, h - 83, 113, 31);
    }
    put(kStatus, 20, h - 37, w - 40, 31);
    InvalidateRect(hwnd_, nullptr, TRUE);
}

void Window::fill(HDC dc, RECT r, COLORREF color) const {
    const auto old = SetDCBrushColor(dc, color);
    FillRect(dc, &r, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
    SetDCBrushColor(dc, old);
}

RECT Window::rect(int x, int y, int width, int height) const {
    return {px(x), px(y), px(x + width), px(y + height)};
}

void Window::label(HDC dc, const std::wstring& text, RECT r, HFONT font,
                   COLORREF color, UINT align) const {
    const auto old_font = SelectObject(dc, font);
    const auto old_color = SetTextColor(dc, color);
    const auto old_mode = SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, text.c_str(), -1, &r, align | DT_NOPREFIX | DT_SINGLELINE |
              DT_END_ELLIPSIS | DT_VCENTER);
    SetBkMode(dc, old_mode);
    SetTextColor(dc, old_color);
    SelectObject(dc, old_font);
}

void Window::paint(HDC dc) const {
    const int w = width_;
    const int h = height_;
    RECT canvas{};
    GetClientRect(hwnd_, &canvas);
    fill(dc, canvas, kPaper);
    const auto caption = [&](const wchar_t* text, int x, int y, int width) {
        label(dc, text, rect(x, y, width, 28), normal_.get(), kMuted);
    };
    fill(dc, rect(0, 0, w, 52), kTint);
    fill(dc, rect(20, 10, 32, 32), kAccent);
    label(dc, kCompany ? L"M" : L"E", rect(20, 10, 32, 32), heading_.get(), kPaper, DT_CENTER);
    label(dc, kTitle, rect(64, 9, 176, 34), heading_.get(), kInk);
    caption(kCompany ? L"公司端" : L"现场端", 218, 12, 72);
    label(dc, L"同机内测 · 请在同一电脑上运行 · 仅 127.0.0.1", rect(280, 12, w - 300, 28),
          bold_.get(), kAccent, DT_RIGHT);
    caption(kCompany ? L"监听端口" : L"公司端口", 20, 68, 81);
    caption(kCompany ? L"选择现场" : L"现场名称", 20, 110, 81);
    caption(L"核对数字", 20, 152, 81);
    caption(L"请在 2 分钟内核对", 343, 152, w - 466);
    fill(dc, rect(0, 194, w, 1), kBorder);
    if (!collapsed_ && kCompany) {
        label(dc, L"新建申请", rect(20, 201, 89, 28), bold_.get(), kInk);
        caption(L"多个端口用逗号分隔，按顺序对应，每批最多 8 项", 112, 201, w - 217);
        caption(L"目标端口", 20, 238, 80);
        caption(L"本机端口", w / 2 + 13, 238, 85);
        caption(L"申请原因", 20, 279, 80);
        fill(dc, rect(0, 321, w, 1), kBorder);
    }
    const int y = table_top();
    const auto* site = current();
    const auto count = site ? site->rows.size() : 0u;
    const std::wstring title = kCompany ? L"映射与申请" : L"访问审批";
    label(dc, title + L"   " + std::to_wstring(count), rect(20, y, 190, 23), bold_.get(), kInk);
    caption(L"现场目标", 30, y + 24, 137);
    caption(L"本机入口", 179, y + 24, 137);
    caption(L"状态", 326, y + 24, 83);
    caption(L"申请原因", 415, y + 24, w - 467);
    if (!kCompany) {
        caption(L"记住的目标仅本次连接有效", 351, h - 173, w - 371);
        fill(dc, rect(0, h - 135, w, 1), kBorder);
        if (pending_approval_site_) {
            label(dc, L"仅本次连接 · 待确认", rect(242, h - 82, w - 475, 28),
                  bold_.get(), kDanger);
        } else if (view_.approve_new) {
            label(dc, L"已开启 · 取消后立即停止自动审批的临时映射",
                  rect(242, h - 82, w - 262, 28), bold_.get(), kDanger);
        } else {
            caption(L"默认关闭，需双方核对后在现场端开启", 242, h - 82, w - 262);
        }
    }
    fill(dc, rect(0, h - 42, w, 42), kSoft);
}

void Window::draw(const DRAWITEMSTRUCT& item) const {
    const auto dc = item.hDC;
    const auto area = item.rcItem;
    if (item.CtlID == kMappings) {
        const bool picked = (item.itemState & ODS_SELECTED) != 0;
        fill(dc, area, picked ? kTint : kPaper);
        const Site* site = current();
        if (site && item.itemID < site->rows.size()) {
            const auto& row = site->rows[item.itemID];
            const auto column = [&](int left, int right, const std::wstring& value, COLORREF color) {
                const RECT cell{area.left + px(left), area.top,
                    std::min(area.left + px(right), area.right), area.bottom};
                label(dc, value, cell, normal_.get(), color);
            };
            const COLORREF state_color = row.stage == Stage::Active ? kGreen :
                row.stage == Stage::Failed || row.stage == Stage::Rejected ? kDanger :
                row.stage == Stage::Pending ? RGB(144, 83, 4) : kMuted;
            column(9, 155, endpoint(row.target.port), kInk);
            column(158, 301, endpoint(row.target.local), kInk);
            column(305, 393, stage_text(row.stage), state_color);
            column(394, width_, row.reason, kMuted);
        }
    } else if (item.CtlType == ODT_BUTTON) {
        const bool disabled = (item.itemState & ODS_DISABLED) != 0;
        const bool pressed = (item.itemState & ODS_SELECTED) != 0;
        const bool primary = item.CtlID == kSubmit || item.CtlID == kConfirm ||
            item.CtlID == kOnce || (item.CtlID == kStart && !view_.running);
        const bool danger = item.CtlID == kEnableNew || item.CtlID == kRevoke || item.CtlID == kDisconnect ||
            item.CtlID == kReject || item.CtlID == kForget ||
            (item.CtlID == kStart && view_.running);
        const COLORREF bg = disabled ? kSoft : pressed ? kTint : primary ? kAccent : kPaper;
        const COLORREF fg = disabled ? RGB(115, 129, 145) : pressed ? kAccent :
            primary ? kPaper : danger ? kDanger : kInk;
        fill(dc, area, primary && !disabled ? kAccent : kBorder);
        RECT inside = area;
        InflateRect(&inside, -1, -1);
        fill(dc, inside, bg);
        label(dc, get_text(item.hwndItem), area, bold_.get(), fg, DT_CENTER);
    }
    if (item.itemState & ODS_FOCUS) {
        RECT outline = area;
        InflateRect(&outline, -3, -3);
        DrawFocusRect(dc, &outline);
    }
}

void Window::set(int id, const std::wstring& value) const {
    if (read(id) != value) SetWindowTextW(child(id), value.c_str());
}

void Window::enable(int id, bool state) const {
    const HWND control = child(id);
    if ((IsWindowEnabled(control) != FALSE) != state) EnableWindow(control, state);
}

const Site* Window::current() const {
    for (const auto& site : view_.sites) if (site.id == site_id_) return &site;
    return nullptr;
}

const Mapping* Window::selected() const {
    const auto* site = current();
    const auto index = SendMessageW(child(kMappings), LB_GETCURSEL, 0, 0);
    if (!site || index < 0 || static_cast<std::size_t>(index) >= site->rows.size()) return nullptr;
    return &site->rows[static_cast<std::size_t>(index)];
}

void Window::set_list(const std::vector<std::wstring>& entries, int id, int pick) {
    const bool list = id == kMappings;
    const HWND target = child(id);
    const auto top = list ? SendMessageW(target, LB_GETTOPINDEX, 0, 0) : 0;
    SendMessageW(target, WM_SETREDRAW, FALSE, 0);
    SendMessageW(target, list ? LB_RESETCONTENT : CB_RESETCONTENT, 0, 0);
    for (const auto& value : entries) {
        if (SendMessageW(target, list ? LB_ADDSTRING : CB_ADDSTRING, 0,
                         reinterpret_cast<LPARAM>(value.c_str())) < 0) {
            throw std::runtime_error("list population");
        }
    }
    if (pick >= 0) {
        if (list && top > 0 && top <= pick) {
            SendMessageW(target, LB_SETTOPINDEX, static_cast<WPARAM>(top), 0);
        }
        SendMessageW(target, list ? LB_SETCURSEL : CB_SETCURSEL, static_cast<WPARAM>(pick), 0);
    }
    SendMessageW(target, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(target, nullptr, TRUE);
}

void Window::selection() {
    const auto* row = selected();
    if (row && kCompany) drafts_[site_id_].selected = row->id;
    const bool pending = row && row->stage == Stage::Pending;
    if (!kCompany) {
        for (const int id : {kOnce, kRemember, kReject}) enable(id, pending);
    }
    enable(kRevoke, row && (row->stage == Stage::Active || row->stage == Stage::Starting ||
                            (kCompany && pending)));
    set(kRevoke, kCompany && pending ? L"撤回申请" : L"停止映射");
    if (row) {
        set(kSelected, std::wstring(stage_text(row->stage)) + L"   ·   " +
            (row->detail.empty() ? row->reason : row->detail + L"   " + row->reason));
    } else {
        set(kSelected, kCompany ? L"选择一行查看详情或停止映射" : L"选择一行查看详情并审批");
    }
}

void Window::refresh(std::uint32_t requested_site) {
    refreshing_ = true;
    const auto old_site = site_id_;
    const auto* prior = selected();
    const auto old_row = prior ? prior->id : 0;
    int old_port = 0;
    if (!kCompany) {
        auto index = SendMessageW(child(kRemembered), CB_GETCURSEL, 0, 0);
        if (index >= 0 && static_cast<std::size_t>(index) < view_.remembered.size()) {
            old_port = view_.remembered[static_cast<std::size_t>(index)];
        }
    }
    auto next = model_.view();
    if constexpr (!kCompany) {
        if (view_.name != next.name) set(kName, next.name);
    }
    if (next.status != view_.status || next.running != view_.running) error_.clear();
    view_ = std::move(next);
    if (requested_site) site_id_ = requested_site;
    if (!current()) site_id_ = view_.sites.empty() ? 0 : view_.sites.front().id;
    const Site* site = current();
    const bool online = site && site->phase == Phase::Online;
    const bool comparing = site && site->phase == Phase::Compare;
    enable(kPort, !view_.running);
    set(kStart, view_.running ? (kCompany ? L"停止监听" : L"结束连接") :
                               (kCompany ? L"开始监听" : L"连接公司端"));
    std::wstring phase = site ? phase_text(site->phase) :
        (view_.running ? (kCompany ? L"等待现场连接" : L"连接中") : L"未连接");
    if (kCompany) {
        int pick = -1;
        int comparing_count = 0;
        std::vector<std::wstring> sites;
        for (const auto& peer : view_.sites) {
            if (peer.id == site_id_) pick = static_cast<int>(sites.size());
            if (peer.phase == Phase::Compare) ++comparing_count;
            std::wstring title = L"#" + std::to_wstring(peer.id) + L"  " + phase_text(peer.phase);
            if (!peer.alias.empty()) title += L"  " + peer.alias;
            if (!peer.name.empty()) title += L"  " + peer.name;
            sites.push_back(std::move(title));
        }
        if (comparing_count && view_.sites.size() > 1) {
            phase += L"   ·   另请核对现场列表 (" + std::to_wstring(comparing_count) + L")";
        }
        set_list(sites, kSites, pick);
        for (auto it = drafts_.begin(); it != drafts_.end();) {
            const auto id = it->first;
            if (std::none_of(view_.sites.begin(), view_.sites.end(),
                             [id](const Site& peer) { return peer.id == id; })) {
                it = drafts_.erase(it);
            } else ++it;
        }
        if (site && !drafts_.count(site_id_)) drafts_[site_id_].alias = site->alias;
        if (site_id_ != old_site) {
            const Draft draft = site ? drafts_.at(site_id_) : Draft{};
            set(kName, draft.alias);
            set(kTargets, draft.targets);
            set(kLocals, draft.locals);
            set(kReason, draft.reason);
        }
        enable(kSites, site != nullptr);
        enable(kName, online);
        enable(kSaveName, online);
        for (int id : {kTargets, kLocals, kReason, kSubmit}) enable(id, online);
    } else {
        std::vector<std::wstring> entries;
        int pick = 0;
        for (int port : view_.remembered) {
            if (port == old_port) pick = static_cast<int>(entries.size());
            entries.push_back(endpoint(port));
        }
        if (entries.empty()) entries.emplace_back(L"暂无已批准目标");
        set_list(entries, kRemembered, pick);
        enable(kForget, online && !view_.remembered.empty());
        enable(kRemembered, online && !view_.remembered.empty());
        SendMessageW(child(kReuse), BM_SETCHECK, view_.reuse ? BST_CHECKED : BST_UNCHECKED, 0);
        if (!online || site_id_ != pending_approval_site_ || view_.approve_new) {
            pending_approval_site_ = 0;
        }
        const bool confirming = pending_approval_site_ != 0;
        enable(kApproveNew, online && !confirming);
        SendMessageW(child(kApproveNew), BM_SETCHECK,
                     online && view_.approve_new ? BST_CHECKED : BST_UNCHECKED, 0);
        for (int id : {kEnableNew, kCancelNew}) {
            enable(id, confirming);
            ShowWindow(child(id), confirming ? SW_SHOWNA : SW_HIDE);
        }
    }
    set(kPhase, phase);
    enable(kConfirm, comparing);
    enable(kDisconnect, site != nullptr);
    set(kDigits, comparing ? site->digits : L"");
    set(kDisconnect, comparing ? L"不一致" : L"断开");
    std::vector<std::wstring> entries;
    int pick = -1;
    if (site) {
        const auto keep = kCompany ? drafts_.at(site_id_).selected : site_id_ == old_site ? old_row : 0;
        for (const auto& row : site->rows) {
            if (row.id == keep || (pick < 0 && row.stage == Stage::Pending)) {
                pick = static_cast<int>(entries.size());
            }
            entries.push_back(endpoint(row.target.port) + L"\t" + endpoint(row.target.local) +
                L"\t" + stage_text(row.stage) + L"\t" + row.reason);
        }
    }
    if (pick < 0 && !entries.empty()) pick = 0;
    set_list(entries, kMappings, pick);
    selection();
    if (pending_approval_site_) {
        set(kStatus, L"仅本次连接自动批准后续 127.0.0.1 新端口，已拒绝或撤销的除外。确认开启？");
    } else {
        set(kStatus, error_.empty() ? view_.status : error_);
    }
    InvalidateRect(child(kStatus), nullptr, TRUE);
    InvalidateRect(hwnd_, nullptr, FALSE);
    refreshing_ = false;
}

std::wstring Window::submit() {
    const auto targets = ports(read(kTargets), false);
    const auto input = read(kLocals);
    const auto locals = trim(input).empty() ? std::vector<int>(targets.size(), 0) : ports(input, true);
    if (targets.empty()) return L"目标端口应为 1 到 65535 的整数，每批最多 8 项";
    if (locals.size() != targets.size()) return L"本机端口应与目标逐一对应，填 0 或全部留空自动分配";
    std::vector<Target> batch;
    for (std::size_t i = 0; i < targets.size(); ++i) batch.push_back({targets[i], locals[i]});
    const auto reason = read(kReason);
    if (trim(reason).empty()) return L"请填写申请原因";
    auto error = model_.submit(site_id_, batch, std::wstring(trim(reason)));
    if (error.empty()) {
        set(kTargets, L"");
        set(kLocals, L"");
    }
    return error;
}

void Window::command(int id, int notification) {
    if (!initialized_ || refreshing_) return;
    if (notification == EN_CHANGE && kCompany && site_id_) {
        auto& draft = drafts_[site_id_];
        if (id == kTargets) draft.targets = read(kTargets);
        if (id == kLocals) draft.locals = read(kLocals);
        if (id == kReason) draft.reason = read(kReason);
        if (id == kName) draft.alias = read(kName);
        return;
    }
    if (id == kMappings && notification == LBN_SELCHANGE) {
        selection();
        return;
    }
    if (id == kSites && kCompany && notification == CBN_SELCHANGE) {
        const auto index = SendMessageW(child(kSites), CB_GETCURSEL, 0, 0);
        if (index >= 0 && static_cast<std::size_t>(index) < view_.sites.size()) {
            const auto requested = view_.sites[static_cast<std::size_t>(index)].id;
            error_.clear();
            refresh(requested);
        }
        return;
    }
    if (notification != BN_CLICKED || !child(id) || !IsWindowEnabled(child(id))) return;
    std::wstring error;
    switch (id) {
    case kStart:
        if (view_.running) model_.stop();
        else {
            const int port = parse_port(read(kPort));
            error = port <= 0 ? L"连接端口应在 1 到 65535 之间" : model_.start(port);
        }
        break;
    case kConfirm: error = model_.confirm(site_id_); break;
    case kDisconnect: model_.disconnect(site_id_); break;
    case kSaveName:
        error = model_.rename(kCompany ? site_id_ : 0, std::wstring(trim(read(kName))));
        if (error.empty() && !kCompany) set(kName, model_.view().name);
        break;
    case kCollapse:
        collapsed_ = !collapsed_;
        set(kCollapse, collapsed_ ? L"＋ 新建" : L"收起");
        layout();
        return;
    case kSubmit: error = submit(); break;
    case kReject:
    case kOnce:
    case kRemember:
        if (const auto* row = selected()) {
            error = model_.decide(site_id_, row->id, id != kReject, id == kRemember);
        }
        break;
    case kRevoke:
        if (const auto* row = selected()) model_.revoke(site_id_, row->id);
        break;
    case kReuse: model_.set_reuse(SendMessageW(child(id), BM_GETCHECK, 0, 0) == BST_CHECKED); break;
    case kApproveNew:
        if (view_.approve_new) {
            error = model_.set_approve_new(site_id_, false);
        } else if (current() && current()->phase == Phase::Online) {
            // Retain only the connection ID. Network callbacks can replace the
            // snapshot while the inline confirmation is being displayed.
            pending_approval_site_ = site_id_;
            approval_deadline_ = GetTickCount64() + 120000;
        }
        break;
    case kCancelNew:
        pending_approval_site_ = 0;
        break;
    case kEnableNew: {
        const auto expected = std::exchange(pending_approval_site_, 0u);
        if (!expected || expected != site_id_ || !current() ||
            current()->phase != Phase::Online || GetTickCount64() >= approval_deadline_) {
            error = L"连接已变更或确认已超时，请重新核对。";
        } else {
            error = model_.set_approve_new(expected, true);
        }
        break;
    }
    case kForget: {
        const auto index = SendMessageW(child(kRemembered), CB_GETCURSEL, 0, 0);
        if (index >= 0 && static_cast<std::size_t>(index) < view_.remembered.size()) {
            model_.forget(view_.remembered[static_cast<std::size_t>(index)]);
        }
        break;
    }
    default: return;
    }
    error_.clear();
    refresh();
    if (!error.empty()) {
        error_ = std::move(error);
        set(kStatus, error_);
        InvalidateRect(child(kStatus), nullptr, TRUE);
    }
}

LRESULT Window::dispatch(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: init(); return 0;
    case WM_SIZE: layout(); return 0;
    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lp);
        RECT bounds = rect(0, 0, kMinWidth, kMinHeight);
        AdjustWindowRect(&bounds, WS_OVERLAPPEDWINDOW, FALSE);
        info->ptMinTrackSize = {bounds.right - bounds.left, bounds.bottom - bounds.top};
        return 0;
    }
    case WM_COMMAND: command(LOWORD(wp), HIWORD(wp)); return 0;
    case WM_TIMER:
        if (wp == kPump) {
            const bool changed = model_.pump();
            if (pending_approval_site_ && GetTickCount64() >= approval_deadline_) {
                pending_approval_site_ = 0;
                error_ = L"确认超时，未开启自动审批。";
                refresh();
            } else if (changed) refresh();
        }
        return 0;
    case WM_MEASUREITEM: {
        auto* item = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (item->CtlID != kMappings) break;
        item->itemHeight = static_cast<UINT>(px(32));
        return TRUE;
    }
    case WM_DRAWITEM:
        draw(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CTLCOLORSTATIC: {
        const auto dc = reinterpret_cast<HDC>(wp);
        const auto id = GetDlgCtrlID(reinterpret_cast<HWND>(lp));
        const COLORREF bg = id == kStatus ? kSoft : kPaper;
        SetTextColor(dc, id == kDigits || id == kPhase ? kAccent :
                         id == kStatus && (!error_.empty() || pending_approval_site_) ? kDanger : kInk);
        SetBkColor(dc, bg);
        SetDCBrushColor(dc, bg);
        return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
    }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC dc = BeginPaint(hwnd_, &ps);
        if (initialized_) paint(dc);
        EndPaint(hwnd_, &ps);
        return 0;
    }
    case WM_DESTROY:
        KillTimer(hwnd_, kPump);
        model_.stop();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd_, msg, wp, lp);
}

LRESULT CALLBACK Window::procedure(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* window = reinterpret_cast<Window*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        window = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        window->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(window));
    }
    if (!window) return DefWindowProcW(hwnd, msg, wp, lp);
    if (msg == WM_NCDESTROY) {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        window->hwnd_ = nullptr;
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    try {
        return window->dispatch(msg, wp, lp);
    } catch (...) {
        if (msg == WM_CREATE) return -1;
        KillTimer(hwnd, kPump);
        PostQuitMessage(2);
        return 0;
    }
}

int Window::run(HINSTANCE instance, int show) {
    HDC screen = GetDC(nullptr);
    if (screen) {
        dpi_ = GetDeviceCaps(screen, LOGPIXELSY);
        ReleaseDC(nullptr, screen);
    }
    INITCOMMONCONTROLSEX controls{sizeof(INITCOMMONCONTROLSEX), ICC_STANDARD_CLASSES};
    if (!InitCommonControlsEx(&controls)) return 1;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.hInstance = instance;
    wc.lpfnWndProc = procedure;
    wc.lpszClassName = kClass;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    if (!RegisterClassExW(&wc)) return 1;
    constexpr DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    RECT bounds = rect(0, 0, 682, 651);
    AdjustWindowRect(&bounds, style, FALSE);
    RECT work{};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0)) {
        bounds.bottom = std::min(bounds.bottom, bounds.top + work.bottom - work.top);
    }
    if (!CreateWindowExW(0, kClass, kTitle, style, CW_USEDEFAULT, CW_USEDEFAULT,
                         bounds.right - bounds.left, bounds.bottom - bounds.top,
                         nullptr, nullptr, instance, this)) return 1;
    ShowWindow(hwnd_, show);
    UpdateWindow(hwnd_);
    MSG message{};
    int result = 0;
    while ((result = GetMessageW(&message, nullptr, 0, 0)) > 0) {
        if (hwnd_ && IsDialogMessageW(hwnd_, &message)) continue;
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    if (hwnd_) DestroyWindow(hwnd_);
    return result == -1 ? 2 : static_cast<int>(message.wParam);
}

}  // namespace
}  // namespace rmt::lite::ui

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    try {
        rmt::lite::ui::Window window;
        const int result = window.run(instance, show);
        if (result == 0) return 0;
    } catch (...) {
        // Never unwind an exception across the Win32 entry point.
    }
    if (show != SW_HIDE) {
        MessageBoxW(nullptr, L"窗口初始化或运行失败，已结束本次测试。", L"RemoteTool Lite",
                    MB_OK | MB_ICONERROR);
    }
    return 1;
}
