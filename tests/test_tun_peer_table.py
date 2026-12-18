"""Exercise the TUN handshake against synthetic Windows TCP tables only."""

import ctypes
from ctypes import wintypes
import ipaddress
import os
import socket
import unittest

from antigravity_connection_watch import _Tcp4, _WindowsTables


LOOP = ipaddress.ip_address("127.0.0.1")
HELPER = (LOOP, 49153)
GUI = (LOOP, 53211)
HELPER_PID, GUI_PID = 110, 220


def _row(pid, local, remote, state=5):
    row = _Tcp4()
    row.pid, row.state = pid, state
    row.local[:], row.remote[:] = local[0].packed, remote[0].packed
    row.local_port, row.remote_port = socket.htons(local[1]), socket.htons(remote[1])
    return row


@unittest.skipUnless(os.name == "nt", "Windows TCP table layout")
class TunPeerTableTests(unittest.TestCase):
    def table(self, *rows):
        payload = bytes(wintypes.DWORD(len(rows))) + b"".join(bytes(row) for row in rows)

        def read_table(buffer, size_ptr, ordered, family, table_class, reserved):
            self.assertEqual(family, socket.AF_INET, "TUN rendezvous must not depend on IPv6")
            size = ctypes.cast(size_ptr, ctypes.POINTER(wintypes.DWORD))
            if buffer is None or size[0] < len(payload):
                size[0] = len(payload)
                return 122  # ERROR_INSUFFICIENT_BUFFER
            buffer[:len(payload)] = payload
            return 0

        tables = _WindowsTables.__new__(_WindowsTables)
        tables.tcp = read_table
        return tables

    def peers(self, *rows):
        tables = self.table(*rows)
        peers = {}
        tables.connections({HELPER_PID}, {GUI_PID}, peers, local_endpoint=HELPER)
        return peers

    def test_unfinished_attempt_is_visible_to_monitor_but_not_restart_recovery(self):
        remote = (ipaddress.ip_address("8.8.8.8"), 443)
        for state in (3, 5):
            table = self.table(_row(HELPER_PID, HELPER, remote, state=state))
            expected = {(HELPER_PID, *remote)}
            self.assertEqual(table.connections({HELPER_PID}, local_endpoint=HELPER), expected)
            self.assertEqual(table.connections({HELPER_PID}, local_endpoint=HELPER, established_only=True),
                             expected if state == 5 else set())

    def test_exact_reverse_pair_ignores_unused_high_port_bits(self):
        client = _row(HELPER_PID, HELPER, GUI)
        server = _row(GUI_PID, GUI, HELPER)
        client.local_port |= 0x12340000
        client.remote_port |= 0x99990000
        server.local_port |= 0x77770000
        server.remote_port |= 0xABCD0000
        self.assertEqual(self.peers(server, client), {(HELPER_PID, *GUI): GUI_PID})

    def test_another_connection_to_same_gui_cannot_verify_this_socket(self):
        for other in ((LOOP, HELPER[1] + 1), (ipaddress.ip_address("127.0.0.2"), HELPER[1])):
            with self.subTest(other=other):
                # Only a different socket has a matching reverse row owned by the GUI.
                self.assertEqual(self.peers(_row(HELPER_PID, HELPER, GUI),
                                            _row(HELPER_PID, other, GUI),
                                            _row(GUI_PID, GUI, other)), {})

    def test_both_owners_and_both_established_rows_are_required(self):
        client = _row(HELPER_PID, HELPER, GUI)
        server = _row(GUI_PID, GUI, HELPER)
        for rows in ((client,), (server,), (_row(999, HELPER, GUI), server),
                     (client, _row(999, GUI, HELPER)),
                     (_row(HELPER_PID, HELPER, GUI, state=3), server),
                     (client, _row(GUI_PID, GUI, HELPER, state=3)),
                     (client, _row(GUI_PID, (LOOP, GUI[1] + 1), HELPER))):
            with self.subTest(rows=rows):
                self.assertEqual(self.peers(*rows), {})
