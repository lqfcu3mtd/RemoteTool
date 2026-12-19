"""Exercise two Lite windows and real Windows OpenSSH on this computer.

Run with Python -I -B. AsyncSSH is a test-only dependency. --self-test checks
the isolated SSH fixture and clients directly, without starting either Lite app.
An optional interface address changes only the control and paired TLS path.
The test SSH server, client and protected file traffic endpoints stay on loopback.
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack
import ipaddress
import os
from pathlib import Path
import random
import re
import select
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import lite_gui_smoke as gui
from lite_presence_gui import reserve_local_port


ADDRESS, SSH_MODE, REGISTERED = 115, 118, 119
USER = "lite-check"
HOST = gui.LOOPBACK
SEED = 0x4C535348
SIZE = 1024 * 1024 + 37
TOOLS = Path(os.environ["SystemRoot"]) / "System32" / "OpenSSH"


def check_clients(root, port, host_key):
    (root / "empty.conf").write_bytes(b"")
    (root / "known_hosts").write_bytes(f"[{HOST}]:{port} ".encode("ascii") + host_key)
    (root / "download.txt").write_bytes(b"get /payload.bin result.bin\n")
    common = [
        "-F", "empty.conf", "-i", "test_key", "-o", "BatchMode=yes",
        "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes",
        "-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=known_hosts", "-o", "GlobalKnownHostsFile=none",
        "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes",
        "-o", "ConnectTimeout=6", "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2",
    ]
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SSH_")}
    env.update(HOME=str(root), USERPROFILE=str(root), SSH_ASKPASS_REQUIRE="never")

    def run(tool, *args):
        path = (TOOLS / (tool + ".exe")).resolve(strict=True)
        options = ["-p"] if tool == "ssh" else ["-S", str(TOOLS / "ssh.exe"), "-P"]
        result = subprocess.run(
            [str(path), *options, str(port), *common, *args], cwd=root, env=env,
            creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=gui.budget(20))
        gui.require(result.returncode == 0, f"{tool} exited with status {result.returncode}")
        return result.stdout

    destination = f"{USER}@{HOST}"
    gui.require(run("ssh", "-T", destination, "lite-test").strip() == b"LITE-OK",
                "unexpected response from test SSH server")
    print("PASS SSH authentication, pinned host key and fixed response", flush=True)
    original = random.Random(SEED).randbytes(SIZE)
    (root / "source.bin").write_bytes(original)
    run("scp", "-q", "-B", "source.bin", destination + ":/payload.bin")
    gui.require((root / "server" / "payload.bin").read_bytes() == original, "SCP upload differs")
    run("sftp", "-q", "-b", "download.txt", destination)
    gui.require((root / "result.bin").read_bytes() == original, "SFTP download differs")
    print(f"PASS scp upload and sftp download, {SIZE} bytes each, seed {SEED}", flush=True)


def check_windows(args, root, service, host_key):
    with ExitStack() as stack:
        denial, denied = gui.reserve(stack)
        denial.listen(1)
        first, first_port = gui.reserve(stack)
        second, second_port = gui.reserve(stack)
        host = args.bind if args.bind != HOST else "localhost"
        port = reserve_local_port(args.bind, host)
        targets = f"{HOST}:{denied},{HOST}:{service}"
        m = gui.Window(stack, args.m, "M")
        e = gui.Window(stack, args.e, "E")
        for w in (m, e):
            gui.require(w.send(SSH_MODE, gui.BM_GETCHECK) == 0, "SSH enabled by default")
            w.click(SSH_MODE)
            gui.require(w.send(SSH_MODE, gui.BM_GETCHECK) == 1, "SSH mode unavailable")
            w.fill(ADDRESS, args.bind if w is m else host)
            w.fill(gui.PORT, port)
        e.fill(gui.NAME, "SSH fixture")
        e.click(gui.SAVE_NAME)
        e.fill(REGISTERED, targets)
        m.click(gui.START)
        gui.wait_for("listener", lambda: not gui.enabled(m.handle(gui.PORT)))
        e.click(gui.START)
        gui.wait_for("comparison codes", lambda: all(
            re.fullmatch("[0-9]{6}", w.read(gui.DIGITS)) for w in (m, e)), 12)
        gui.require(m.read(gui.DIGITS) == e.read(gui.DIGITS), "comparison mismatch")
        gui.require(not gui.enabled(e.handle(REGISTERED)), "SSH target list not locked")
        m.click(gui.CONFIRM)
        gui.require(not gui.enabled(m.handle(gui.SUBMIT)), "one-sided confirmation accepted")
        e.click(gui.CONFIRM)
        gui.wait_for("both windows online", lambda: all(
            "已连接" in w.read(gui.PHASE) for w in (m, e)))
        for control_id in (gui.APPROVE_NEW, gui.REMEMBER, gui.REUSE):
            gui.require(not gui.enabled(e.handle(control_id)), "SSH grants must be manual")
        m.fill(gui.TARGETS, targets)
        m.fill(gui.LOCALS, f"{first_port},{second_port}")
        m.fill(gui.REASON, "SSH 本机互通测试")
        first.close()
        second.close()
        m.click(gui.SUBMIT)

        def both(index, target, stage):
            def matches(w):
                if w.send(gui.MAPPINGS, gui.LB_GETCOUNT) <= index:
                    return False
                row = w.item(gui.MAPPINGS, index)
                return f"{HOST}:{target}" in row and stage in row
            gui.wait_for(f"row {index} {stage}", lambda: all(matches(w) for w in (m, e)))

        both(0, denied, "待审批")
        both(1, service, "待审批")
        gui.require(not gui.enabled(e.handle(gui.ONCE)), "an SSH request was pre-selected")
        e.select(0)
        e.click(gui.REJECT)
        both(0, denied, "已拒绝")
        gui.expect_closed(first_port)
        gui.expect_closed(second_port)
        e.select(1)
        e.click(gui.ONCE)
        both(1, service, "已授权")
        print("PASS batch request, denial and explicit SSH approval", flush=True)
        check_clients(root, second_port, host_key)
        e.select(1)
        e.click(gui.REVOKE)
        both(1, service, "已停止")
        gui.expect_closed(second_port)
        gui.require(not select.select([denial], [], [], 0)[0], "denied test server was contacted")
    print("PASS revoked listener closed, denied target untouched and both windows exited")


async def exercise(args, root, asyncssh):
    server_dir = root / "server"
    server_dir.mkdir()
    server_key = asyncssh.generate_private_key("ssh-ed25519")
    # Let Windows OpenSSH create its own private-key ACL in this fresh directory.
    subprocess.run([str(TOOLS / "ssh-keygen.exe"), "-q", "-t", "ed25519", "-N", "",
                    "-C", USER, "-f", "test_key"], cwd=root, check=True,
                   creationflags=subprocess.CREATE_NO_WINDOW, timeout=gui.budget(8),
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    public = asyncssh.read_public_key(root / "test_key.pub")
    connections = set()

    class TestServer(asyncssh.SSHServer):
        def connection_made(self, connection):
            self.connection = connection
            connections.add(connection)

        def connection_lost(self, exc):
            connections.discard(self.connection)

        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == USER and key == public

    async def fixed_response(process):
        if process.command != "lite-test":
            process.exit(1)
            return
        process.stdout.write("LITE-OK\n")
        process.exit(0)

    class TestSFTP(asyncssh.SFTPServer):
        def exit(self):
            # OpenSSH scp expects an SSH exit status even in SFTP mode.
            # Report it after AsyncSSH closes the outstanding file handles.
            payload = server_dir / "payload.bin"
            complete = payload.is_file() and payload.stat().st_size == SIZE
            self.channel.exit(0 if complete else 1)

    listener = await asyncssh.create_server(
        TestServer, HOST, 0, config=None, server_host_keys=[server_key],
        process_factory=fixed_response, login_timeout=10,
        sftp_factory=lambda channel: TestSFTP(channel, chroot=str(server_dir)))
    try:
        params = root, listener.get_port(), server_key.export_public_key("openssh")
        # Keep the server loop responsive while Win32 messages and clients block.
        if args.self_test:
            print("Fixture self-test only, no Lite processes", flush=True)
            await asyncio.to_thread(check_clients, *params)
        else:
            await asyncio.to_thread(check_windows, args, *params)
    finally:
        listener.close()
        await asyncio.wait_for(listener.wait_closed(), 3)
        for connection in tuple(connections):
            connection.abort()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--m", type=Path)
    parser.add_argument("--e", type=Path)
    parser.add_argument("--deps", type=Path, help="explicit directory containing AsyncSSH")
    parser.add_argument("--bind", default=HOST, help="this computer's private IPv4 for the Lite link")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test and (args.m or args.e):
        parser.error("--self-test cannot be combined with --m or --e")
    if not args.self_test and not (args.m and args.e):
        parser.error("both --m and --e are required")
    try:
        local_ip = ipaddress.IPv4Address(args.bind)
        if args.bind != HOST and not any(local_ip in ipaddress.ip_network(net) for net in
                                          ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("expected a local private IPv4 address")
        if args.deps:
            sys.path.insert(0, str(args.deps.resolve(strict=True)))
        import asyncssh
        gui.DEADLINE = time.monotonic() + 85
        with tempfile.TemporaryDirectory(prefix="rmt-lite-ssh-") as directory:
            asyncio.run(asyncio.wait_for(exercise(args, Path(directory), asyncssh), 90))
    except (ImportError, RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"FAIL Lite SSH: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
