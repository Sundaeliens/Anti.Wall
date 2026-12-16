"""Single-use TUN worker installed with the Windows service. No setup or UI."""

import ctypes
import os
from pathlib import Path
import re
import socket
import sys
import tempfile

from antigravity_connection_watch import _WindowsTables
from antigravity_tun_core import pinned_engine
from antigravity_tun_session import _run, _send, _verify_peer, TunHandshakeError


def serve(parent, port, ticket):
    with socket.create_connection(("127.0.0.1", port), timeout=8) as sock:
        # Session 0 is intentionally separate from the user's desktop. The
        # trusted service obtained this PID from the restricted Windows pipe.
        try:
            _verify_peer(_WindowsTables(), sock, parent)
        except TunHandshakeError as exc:
            _send(sock, {"handshake_error": exc.code, "winerror": exc.winerror})
            return 5
        _send(sock, {"ticket": ticket})
        sock.settimeout(35)
        try:
            with pinned_engine():
                _run(sock, service=True)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            try:
                _send(sock, {"error": "TUN 服务会话中断，请检查服务状态。"})
            except OSError:
                pass
            return 4
    return 0


def main():
    if (len(sys.argv) != 1 or not getattr(sys, "frozen", False)
            or not ctypes.windll.shell32.IsUserAnAdmin() or not sys.stdin):
        return 3
    session_id = ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session_id)) or session_id.value:
        return 3
    root = Path(sys.executable).resolve().parent
    if (root / "runtime" != Path(tempfile.gettempdir()).resolve()
            or (root / "runtime").resolve() != root / "runtime"):
        return 3
    line = sys.stdin.buffer.readline(128).decode("utf-8-sig").strip()
    match = re.fullmatch(r"([0-9]{1,10}) ([0-9]{1,5}) ([a-f0-9]{64})", line)
    if not match or not 1024 <= int(match[2]) <= 65535:
        return 2
    return serve(int(match[1]), int(match[2]), match[3])


if __name__ == "__main__":
    raise SystemExit(main())
