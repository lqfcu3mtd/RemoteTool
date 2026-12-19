"""Verify presence-only mode in two hidden Lite processes on one machine."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import ipaddress
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.dont_write_bytecode = True
import lite_gui_smoke as gui


# Stable Win32 IDs in apps/lite/ui_ids.h.
DISCONNECT, PRESENCE, ADDRESS = 109, 114, 115
PEER_ADDRESS, SITE_NAME, REMEMBERED = 116, 117, 305
CB_GETCOUNT = 0x146


def reserve_local_port(bind, host):
    address = ipaddress.IPv4Address(bind)
    gui.require(not (address.is_unspecified or address.is_multicast or address.is_reserved),
                "a specific local IPv4 address is required")
    gui.require(host.casefold() in {bind, "localhost", socket.gethostname().casefold()},
                "host must be localhost, the bind address or this machine's hostname")
    if host.casefold() == "localhost":
        gui.require(bind == gui.LOOPBACK, "localhost requires the default loopback address")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # Binding also verifies that the specified address belongs to this host.
        reservation.bind((bind, 0))
        return reservation.getsockname()[1]


def configure(window, address, port):
    gui.require(window.send(PRESENCE, gui.BM_GETCHECK) == 0, "presence mode was not opt-in")
    window.click(PRESENCE)
    gui.require(window.send(PRESENCE, gui.BM_GETCHECK) == 1, "mode selection did not stick")
    gui.require(gui.enabled(window.handle(ADDRESS)), "address was not editable")
    window.fill(ADDRESS, address)
    window.fill(gui.PORT, port)
    gui.require(window.read(ADDRESS) == address, "address field changed unexpectedly")


def check_presence_only(m, e):
    for window in (m, e):
        gui.require(window.send(PRESENCE, gui.BM_GETCHECK) == 1, "mode changed while connected")
        gui.require(window.send(gui.MAPPINGS, gui.LB_GETCOUNT) == 0, "unexpected mapping")
        controls = ((gui.TARGETS, gui.LOCALS, gui.REASON, gui.SUBMIT) if window is m else
                    (gui.ONCE, gui.REMEMBER, gui.REJECT, gui.REUSE, REMEMBERED, gui.FORGET,
                     gui.APPROVE_NEW, gui.ENABLE_NEW, gui.CANCEL_NEW))
        for control in (PRESENCE, ADDRESS, gui.PORT, gui.MAPPINGS, gui.REVOKE, *controls):
            gui.require(not gui.enabled(window.handle(control)),
                        f"{window.role} control {control} unexpectedly available")


def run(args):
    gui.DEADLINE = time.monotonic() + 42
    port = reserve_local_port(args.bind, args.host)
    with ExitStack() as stack:
        m = gui.Window(stack, args.m, "M")
        e = gui.Window(stack, args.e, "E")
        configure(m, args.bind, port)
        configure(e, args.host, port)
        m.click(gui.START)
        gui.wait_for("presence listener", lambda: not gui.enabled(m.handle(gui.PORT)))
        e.click(gui.START)
        gui.wait_for("comparison codes", lambda: all(
            re.fullmatch("[0-9]{6}", w.read(gui.DIGITS)) for w in (m, e)), 12)
        gui.require(m.read(gui.DIGITS) == e.read(gui.DIGITS), "comparison mismatch")
        gui.require(m.read(SITE_NAME) == "核对后显示", "site name visible before confirmation")
        check_presence_only(m, e)
        original = e.read(gui.NAME)
        e.fill(gui.NAME, "Draft-Site" if original != "Draft-Site" else "Draft-Alt")
        gui.wait_for("unsaved name blocks disclosure", lambda: not gui.enabled(e.handle(gui.CONFIRM)))
        gui.require(m.read(SITE_NAME) == "核对后显示", "unsaved name disclosed")
        e.fill(gui.NAME, original)
        e.click(gui.CONFIRM)
        gui.require("已连接" not in e.read(gui.PHASE), "one-sided confirmation accepted")
        gui.require(not gui.enabled(e.handle(gui.NAME)) and not gui.enabled(e.handle(gui.SAVE_NAME)),
                    "shared name could change during confirmation")
        m.click(gui.CONFIRM)
        gui.wait_for("both parties online", lambda: all(
            "已连接" in w.read(gui.PHASE) for w in (m, e)))
        print("PASS presence-only comparison and mutual confirmation", flush=True)
        check_presence_only(m, e)
        gui.require(e.read(PEER_ADDRESS) == args.bind, "incorrect server IPv4 display")
        client_address = ipaddress.IPv4Address(m.read(PEER_ADDRESS))
        gui.require(not client_address.is_unspecified and
                    (args.bind != gui.LOOPBACK or str(client_address) == gui.LOOPBACK),
                    "incorrect client IPv4 display")
        gui.check_names(m, e)
        gui.wait_for("site name display on both windows", lambda: all(
            w.read(SITE_NAME) == e.read(gui.NAME) for w in (m, e)))
        print("PASS peer address and confirmed site name display", flush=True)
        check_presence_only(m, e)
        print("PASS mapping and approval controls unavailable", flush=True)

        e.click(DISCONNECT)
        gui.wait_for("peer disconnect", lambda: m.send(gui.SITES, CB_GETCOUNT) == 0
                     and gui.enabled(e.handle(PRESENCE)) and gui.enabled(e.handle(ADDRESS)))
        m.click(gui.START)  # Listening stops independently of a single E.
        gui.wait_for("listener shutdown", lambda: gui.enabled(m.handle(PRESENCE))
                     and gui.enabled(m.handle(ADDRESS)))
        gui.require(all("已连接" not in w.read(gui.PHASE) for w in (m, e)),
                    "connected state survived disconnect")
    print("PASS disconnect and clean shutdown of both processes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--m", type=Path, required=True)
    parser.add_argument("--e", type=Path, required=True)
    parser.add_argument("--bind", default=gui.LOOPBACK, help="specific IPv4 of this machine")
    parser.add_argument("--host", default="localhost", help="a name or IP for this machine")
    args = parser.parse_args()
    try:
        run(args)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL Lite presence: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
