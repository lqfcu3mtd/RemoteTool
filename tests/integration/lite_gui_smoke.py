"""Exercise the two real Lite windows and their encrypted loopback data path."""

from __future__ import annotations

import argparse
import ctypes as ct
from ctypes import wintypes as wt
from contextlib import ExitStack, contextmanager
import errno
from pathlib import Path
import random
import re
import select
import socket
import subprocess
import sys
import time


LOOPBACK = "127.0.0.1"
DEADLINE = 0.0

# apps/lite/ui_ids.h. No private test mode, control socket or confirmation bypass.
PORT, START, SITES, NAME, SAVE_NAME = 101, 102, 104, 105, 106
DIGITS, CONFIRM, PHASE = 107, 108, 110
MAPPINGS, REVOKE = 111, 113
TARGETS, LOCALS, REASON, SUBMIT = 201, 202, 203, 204
ONCE, REMEMBER, REJECT, REUSE, FORGET = 301, 302, 303, 304, 306
APPROVE_NEW, ENABLE_NEW, CANCEL_NEW = 307, 308, 309
WM_SETTEXT, WM_GETTEXT, WM_CLOSE, WM_COMMAND = 0xC, 0xD, 0x10, 0x111
BM_GETCHECK, BM_CLICK = 0xF0, 0xF5
LB_SETCURSEL, LB_GETTEXT, LB_GETTEXTLEN, LB_GETCOUNT = 0x186, 0x189, 0x18A, 0x18B
LBN_SELCHANGE = 1
CB_GETLBTEXT, CB_GETLBTEXTLEN = 0x148, 0x149

user32 = ct.WinDLL("user32", use_last_error=True)
ENUM_PROC = ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)


def bind(name, result, *params):
    api = getattr(user32, name)
    api.restype = result
    api.argtypes = params
    return api


enum_windows = bind("EnumWindows", wt.BOOL, ENUM_PROC, wt.LPARAM)
window_owner = bind("GetWindowThreadProcessId", wt.DWORD, wt.HWND, ct.POINTER(wt.DWORD))
class_name = bind("GetClassNameW", ct.c_int, wt.HWND, wt.LPWSTR, ct.c_int)
child = bind("GetDlgItem", wt.HWND, wt.HWND, ct.c_int)
enabled = bind("IsWindowEnabled", wt.BOOL, wt.HWND)
send_timeout = bind("SendMessageTimeoutW", ct.c_ssize_t, wt.HWND, wt.UINT,
                    wt.WPARAM, wt.LPARAM, wt.UINT, wt.UINT, ct.POINTER(ct.c_size_t))
post = bind("PostMessageW", wt.BOOL, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def budget(limit=6.0):
    left = DEADLINE - time.monotonic()
    require(left > 0, "overall deadline exceeded")
    return min(left, limit)


def wait_for(name, condition, limit=8.0):
    end = time.monotonic() + budget(limit)
    while not condition():
        require(time.monotonic() < end, "timed out waiting for " + name)
        time.sleep(0.03)


def owner(hwnd):
    pid = wt.DWORD()
    window_owner(hwnd, ct.byref(pid))
    return pid.value


class Window:
    def __init__(self, stack, executable, role):
        startup = subprocess.STARTUPINFO()
        startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        self.role = role
        self.hwnd = None
        self.proc = subprocess.Popen(
            [str(executable.resolve(strict=True))], startupinfo=startup,
            creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(self.close)
        wait_for(role + " main window", self.find)

    def check_process(self):
        code = self.proc.poll()
        require(code is None, f"{self.role} exited early ({code})")

    def find(self):
        self.check_process()

        @ENUM_PROC
        def visit(hwnd, _):
            if owner(hwnd) == self.proc.pid:
                label = ct.create_unicode_buffer(128)
                if class_name(hwnd, label, len(label)) and label.value == "RemoteToolLite" + self.role:
                    self.hwnd = hwnd
            return True

        require(enum_windows(visit, 0), "EnumWindows failed")
        return self.hwnd and child(self.hwnd, START)

    def handle(self, control):
        self.check_process()
        hwnd = child(self.hwnd, control) if control else self.hwnd
        require(hwnd and owner(hwnd) == self.proc.pid, f"{self.role} missing control {control}")
        return hwnd

    def send(self, control, message, wparam=0, lparam=0):
        result = ct.c_size_t()
        # SMTO_BLOCK | SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT.
        success = send_timeout(self.handle(control), message, wparam, lparam,
                               0x23, max(1, int(budget(2) * 1000)), ct.byref(result))
        require(success, f"{self.role} control {control} message {message} failed")
        return ct.c_ssize_t(result.value).value

    def click(self, control):
        wait_for(f"{self.role} enable {control}", lambda: enabled(self.handle(control)))
        self.send(control, BM_CLICK)

    def fill(self, control, value):
        buf = ct.create_unicode_buffer(str(value))
        require(self.send(control, WM_SETTEXT, 0, ct.addressof(buf)),
                f"{self.role} control {control} could not be set")

    def read(self, control):
        buf = ct.create_unicode_buffer(256)
        self.send(control, WM_GETTEXT, len(buf), ct.addressof(buf))
        return buf.value

    def item(self, control, index):
        # Both string controls display bounded names, endpoints and reasons.
        length, read = ((CB_GETLBTEXTLEN, CB_GETLBTEXT) if control == SITES
                        else (LB_GETTEXTLEN, LB_GETTEXT))
        buf = ct.create_unicode_buffer(1024)
        size = self.send(control, length, index)
        require(0 <= size < len(buf), "item text length out of range")
        require(self.send(control, read, index, ct.addressof(buf)) >= 0, "item text read failed")
        return buf.value

    def row(self, index, port, stage):
        if self.send(MAPPINGS, LB_GETCOUNT) <= index:
            return False
        text = self.item(MAPPINGS, index)
        return text.startswith(f"{LOOPBACK}:{port}\t") and stage in text

    def select(self, index):
        require(self.send(MAPPINGS, LB_SETCURSEL, index) == index, "selection failed")
        self.send(0, WM_COMMAND, MAPPINGS | (LBN_SELCHANGE << 16), self.handle(MAPPINGS))

    def close(self):
        if self.proc.poll() is None and self.hwnd and owner(self.hwnd) == self.proc.pid:
            post(self.hwnd, WM_CLOSE, 0, 0)
        try:
            code = self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=1)
            raise RuntimeError(self.role + " failed to exit cleanly") from None
        require(code == 0, f"{self.role} exit code {code}")


def reserve(stack):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    sock.bind((LOOPBACK, 0))
    return sock, sock.getsockname()[1]


def expect_closed(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(budget(5))
        result = client.connect_ex((LOOPBACK, port))
        require(result in (errno.ECONNREFUSED, 10061), "expected an explicit loopback refusal")


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        sock.settimeout(budget())
        part = sock.recv(length - len(data))
        require(part, "unexpected EOF in echo")
        data.extend(part)
    return data


@contextmanager
def echo_stream(listener, port):
    # Deterministic synthetic bytes, with no production credentials or service.
    payload = random.Random(0x4C495445).randbytes(128 * 1024 + 13)
    with socket.create_connection((LOOPBACK, port), timeout=budget()) as client:
        listener.settimeout(budget())
        peer, address = listener.accept()
        with peer:
            require(address[0] == LOOPBACK, "non-loopback peer")
            for offset in range(0, len(payload), 8192):
                part = payload[offset:offset + 8192]
                client.settimeout(budget())
                client.sendall(part)
                received = read_exact(peer, len(part))
                require(received == part, "outgoing bytes differ")
                peer.settimeout(budget())
                peer.sendall(received)
                require(read_exact(client, len(part)) == part, "incoming bytes differ")
            # Keep both sockets open while revoking. Only the mapping can
            # initiate the close observed by the client and echo endpoint.
            yield client, peer


def expect_disconnected(sock):
    sock.settimeout(budget(4))
    try:
        require(sock.recv(1) == b"", "unexpected data after revocation")
    except (ConnectionAbortedError, ConnectionResetError):
        return
    except TimeoutError:
        raise RuntimeError("active stream survived revocation") from None


def check_names(m, e):
    # Compare the real default in memory only. Never log a machine name.
    name = ct.create_unicode_buffer(256)
    length = wt.DWORD(len(name))
    require(ct.windll.kernel32.GetComputerNameW(name, ct.byref(length))
            and e.read(NAME) == name.value, "default hostname mismatch")
    e.fill(NAME, "Sample-Site")
    e.click(SAVE_NAME)
    wait_for("site name synchronization", lambda: "Sample-Site" in m.item(SITES, 0))
    m.fill(NAME, "Local-Alias")
    m.click(SAVE_NAME)
    wait_for("local alias", lambda: "Local-Alias" in m.item(SITES, 0))
    require(e.read(NAME) == "Sample-Site", "alias changed the site name")
    e.fill(NAME, "")
    e.click(SAVE_NAME)
    wait_for("restored hostname with unchanged alias", lambda:
             name.value in m.item(SITES, 0) and "Local-Alias" in m.item(SITES, 0))
    print("PASS hostname, site rename, independent alias and restore", flush=True)


def run(m_exe, e_exe):
    global DEADLINE
    DEADLINE = time.monotonic() + 45
    with ExitStack() as stack:
        denied, denied_port = reserve(stack)
        allowed, allowed_port = reserve(stack)
        new_target, new_port = reserve(stack)
        denied.listen(2)
        allowed.listen(2)
        new_target.listen(2)
        control, control_port = reserve(stack)
        local1, port1 = reserve(stack)
        local2, port2 = reserve(stack)
        m, e = Window(stack, m_exe, "M"), Window(stack, e_exe, "E")
        m.fill(PORT, control_port)
        e.fill(PORT, control_port)
        control.close()
        m.click(START)
        wait_for("M listener", lambda: not enabled(m.handle(PORT)))
        e.click(START)
        wait_for("both comparison codes", lambda: all(
            re.fullmatch("[0-9]{6}", win.read(DIGITS)) for win in (m, e)), 12)
        require(m.read(DIGITS) == e.read(DIGITS), "pairing comparison failed")
        m.click(CONFIRM)
        require("已连接" not in m.read(PHASE) and not enabled(m.handle(SUBMIT)),
                "one-sided confirmation enabled access")
        e.click(CONFIRM)
        wait_for("two-sided confirmation", lambda: all(
            "已连接" in win.read(PHASE) for win in (m, e)))
        require(e.send(REUSE, BM_GETCHECK) == 1, "remembered-target reuse should default to on")
        require(e.send(APPROVE_NEW, BM_GETCHECK) == 0, "new targets must default to manual")
        e.click(APPROVE_NEW)
        require(e.send(APPROVE_NEW, BM_GETCHECK) == 0, "new targets enabled before confirmation")
        e.click(CANCEL_NEW)
        require(e.send(APPROVE_NEW, BM_GETCHECK) == 0, "cancellation enabled new targets")
        require(e.send(REUSE, BM_GETCHECK) == 1, "approval controls are not independent")
        print("PASS paired two real processes with matching comparison codes", flush=True)
        print("PASS approval defaults and cancellation before activation", flush=True)
        check_names(m, e)

        def both(index, port, stage):
            wait_for(f"mapping {index} state {stage}",
                     lambda: all(win.row(index, port, stage) for win in (m, e)))

        m.fill(TARGETS, f"{denied_port},{allowed_port}")
        m.fill(LOCALS, f"{port1},{port2}")
        m.fill(REASON, "Lite 本机测试")
        local1.close()
        local2.close()
        m.click(SUBMIT)
        both(0, denied_port, "待审批")
        both(1, allowed_port, "待审批")
        e.select(0)
        e.click(REJECT)
        both(0, denied_port, "已拒绝")
        expect_closed(port1)
        expect_closed(port2)
        require(not select.select([denied, allowed], [], [], 0)[0],
                "a target was reached before approval")
        print("PASS batch delivery, denied and pending ports both closed", flush=True)

        e.select(1)
        e.click(ONCE)
        both(1, allowed_port, "已授权")
        with echo_stream(allowed, port2) as (client, peer):
            print("PASS 131085 bytes in each direction through the approved mapping", flush=True)
            e.select(1)
            e.click(REVOKE)
            both(1, allowed_port, "已停止")
            expect_disconnected(client)
            expect_disconnected(peer)
            print("PASS revocation closed both ends of an active stream", flush=True)
        expect_closed(port2)
        require(not select.select([denied], [], [], 0)[0], "denied target was reached")
        print("PASS stopped mapping rejects new connections", flush=True)

        def request(port):
            m.fill(TARGETS, port)
            m.fill(LOCALS, "0")
            m.fill(REASON, "Lite 本机测试")
            m.click(SUBMIT)

        request(allowed_port)
        both(2, allowed_port, "待审批")  # ONCE did not persist a rule.
        e.select(2)
        e.click(REMEMBER)
        both(2, allowed_port, "已授权")
        e.click(REVOKE)
        both(2, allowed_port, "已停止")
        request(allowed_port)
        both(3, allowed_port, "已授权")
        e.click(REUSE)
        both(3, allowed_port, "已停止")
        e.click(REUSE)
        request(allowed_port)
        both(4, allowed_port, "已授权")
        e.click(FORGET)
        both(4, allowed_port, "已停止")
        request(allowed_port)
        both(5, allowed_port, "待审批")
        e.select(5)
        e.click(REJECT)
        both(5, allowed_port, "已拒绝")
        print("PASS ephemeral ports, remembered target, disable and forget", flush=True)

        e.click(APPROVE_NEW)
        require(e.send(APPROVE_NEW, BM_GETCHECK) == 0, "confirmation was skipped")
        e.click(ENABLE_NEW)
        require(e.send(APPROVE_NEW, BM_GETCHECK) == 1, "confirmation did not take effect")
        request(denied_port)
        both(6, denied_port, "待审批")  # Explicit refusal takes precedence.
        request(new_port)
        both(7, new_port, "已授权")
        e.click(APPROVE_NEW)
        require(e.send(APPROVE_NEW, BM_GETCHECK) == 0, "temporary approval still on")
        both(7, new_port, "已停止")
        request(new_port)
        both(8, new_port, "待审批")
        both(6, denied_port, "待审批")
        require(not select.select([denied], [], [], 0)[0], "approval bypassed prior refusal")
        print("PASS temporary approval, refusal precedence and return to manual", flush=True)
    print("PASS both GUI processes exited normally")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--m", type=Path, required=True)
    parser.add_argument("--e", type=Path, required=True)
    args = parser.parse_args()
    try:
        run(args.m, args.e)
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL Lite GUI smoke: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
