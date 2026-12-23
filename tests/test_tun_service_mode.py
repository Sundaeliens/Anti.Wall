"""No elevation, system proxy changes or SCM writes. Only local IPC and temporary files."""
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
from unittest import TestCase
from unittest.mock import patch

import antigravity_service_worker as worker
import antigravity_tun_service as service
import antigravity_tun_session as session
from antigravity_outbound import Adapter
from antigravity_brand import APP_VERSION
from antigravity_tun_rules import _first_run_patterns


class ServiceModeTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.mock(service, 'config_dir', return_value=self.root)
        self.manager = self.mock(service, '_elevate', side_effect=AssertionError("unexpected UAC"))
        self.state = self.mock(service, '_probe', return_value=(False, False, "", "尚未安装服务"))
        self.ready = (True, True, APP_VERSION, '服务已就绪')

    def mock(self, obj, name, **kwargs):
        item = patch.object(obj, name, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def test_default_portable_install_repair_switch_uninstall(self):
        self.assertFalse(service.status()['enabled'])
        self.assertFalse((self.root / "tun-mode.json").exists())
        with self.assertRaises(RuntimeError):
            service.select(True)
        self.manager.assert_not_called()
        self.manager.side_effect = None
        self.manager.return_value = 0
        self.state.return_value = self.ready
        self.assertTrue(service.manage('install')['enabled'])
        self.assertTrue(service.enabled())
        self.assertFalse(service.select(False)['enabled'])
        self.assertTrue(service.select(True)['enabled'])
        self.manager.assert_called_once_with('install')
        self.assertTrue(service.manage('repair')['enabled'])
        self.state.return_value = (False, False, "", "尚未安装服务")
        self.assertFalse(service.manage('uninstall')['enabled'])
        self.assertFalse(service.enabled())
        self.assertEqual([x.args[0] for x in self.manager.call_args_list], ['install','repair','uninstall'])

    def test_failed_setup_preserves_mode_and_rejects_other_actions(self):
        with self.assertRaises(ValueError):
            service.manage('not-a-command')
        self.manager.assert_not_called()
        self.manager.side_effect = None
        self.manager.return_value = 12
        with self.assertRaisesRegex(RuntimeError,"目录冲突"):
            service.manage('install')
        self.assertFalse(service.enabled())
        service._save_mode(True)
        with self.assertRaises(RuntimeError):
            service.manage('uninstall')
        self.assertTrue(service.enabled())
        self.manager.return_value = 19
        self.assertFalse(service.manage('uninstall')['enabled'])
        self.assertFalse(service.enabled())

    def test_service_unavailable_stays_closed_no_uac(self):
        service._save_mode(True)
        with patch.object(session,'check_conflicts'), patch.object(session,'pinned_engine',return_value=nullcontext()), \
                patch.object(session._CORE_IMAGES,'get'), patch.object(session, '_start_worker') as start:
            with self.assertRaisesRegex(RuntimeError, "便携模式"):
                session.TunSession().__enter__()
            start.assert_not_called()
        self.manager.assert_not_called()

    def test_callback_and_session_release_in_both_modes(self):
        # One real loopback socket for each mode. The worker is a local stand-in.
        for selected in (True, False):
            service._save_mode(selected)
            def start(port, token):
                channel = socket.create_connection(("127.0.0.1", port), timeout=3)
                self.addCleanup(channel.close)
                session._send(channel, dict(ticket=token))
                session._send(channel, dict(ok=True))
            with patch.object(session, 'check_conflicts'), patch.object(session,'pinned_engine',return_value=nullcontext()), \
                    patch.object(session._CORE_IMAGES,'get'), patch.object(session, '_start_worker',side_effect=start) as portable, \
                    patch.object(service, 'launch',side_effect=start) as broker:
                with session.TunSession() as tun:
                    self.assertEqual(tun.service, selected)
                self.assertEqual(broker.call_count, int(selected))
                self.assertEqual(portable.call_count, int(not selected))
                self.assertIsNone(tun.sock)
        self.manager.assert_not_called()

    def test_service_rejects_invalid_summary_and_oversize_before_sending(self):
        path = self.root / ("1" * 64 + ".yaml")
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"订阅内容"):
            session._provider_bytes({"a":path})
        with patch.object(session, '_MAX_PROVIDER',2), self.assertRaises(ValueError):
            session._provider_bytes({"a":path})

    def test_worker_rejects_corrupt_provider(self):
        a,b = socket.socketpair()
        with a,b:
            a.sendall(struct.pack('!I', 3) + b'bad')
            with self.assertRaisesRegex(ValueError, '订阅校验'):
                session._receive_providers(b, {'A':'a'*64}, self.root)
            self.assertEqual(list(self.root.iterdir()), [])
            a.sendall(struct.pack('!I', 16777217))
            with self.assertRaisesRegex(ValueError, '长度'):
                session._receive_providers(b, {'A':'a'*64}, self.root)

    def test_cross_session_localappdata_rule(self):
        user = r'C:\Users\test\AppData\Local'
        main = r'C:\Apps\Codex\Codex.exe'
        files = [r'C:\Apps\Codex\resources\cua_node\bin\node_repl.exe']
        with patch.dict(os.environ, {'LOCALAPPDATA':r'C:\SystemProfile'}):
            routes = list(_first_run_patterns(main, files, user))
        self.assertTrue(routes)
        self.assertIn("Users", routes[0])
        self.assertNotIn("SystemProfile", routes[0])

    def test_real_worker_protocol_tun_lifecycle_and_disconnect(self):
        # Service callback uses Windows TCP ownership, with adapter mounting mocked.
        active = Adapter("a" * 32, "LAN", 12)
        other = Adapter("b" * 32, "LAN", 13)
        with patch("antigravity_outbound.adapters", return_value=([active, other], ())):
            self._exercise_worker(active, other)

    def _exercise_worker(self, active, other):
        for explicit_stop in (False, True):
            data = b"proxies: []"
            source = self.root / (hashlib.sha256(data).hexdigest() + '.yaml')
            source.write_bytes(data)
            marker = 'f' * 64
            with socket.socket() as srv, patch.object(worker,'pinned_engine',return_value=nullcontext()), \
                    patch.object(session,'TunCore') as factory, patch.object(
                        session, 'tun_ready', side_effect=lambda: bool(factory.return_value.__enter__.return_value.mount.called
                                                                      and not factory.return_value.__exit__.called)):
                srv.bind(('127.0.0.1',0))
                srv.listen(1)
                srv.settimeout(5)
                core = factory.return_value.__enter__.return_value
                core.process.poll.return_value = None
                seen = []
                def inspect(profiles, settings, *args, **kwargs):
                    self.assertNotEqual(profiles['group'],source)
                    self.assertEqual(profiles['group'].read_bytes(),data)
                    self.assertEqual(profiles['group'],profiles['duplicate'])
                    self.assertEqual(settings['_user_local'],os.environ['LOCALAPPDATA'])
                    seen.append(profiles['group'])
                core.configure.side_effect = inspect
                thread = threading.Thread(target=worker.serve, args=(os.getpid(),srv.getsockname()[1],marker))
                thread.start()
                try:
                    channel,_ = srv.accept()
                    with channel:
                        channel.settimeout(4)
                        session._read_handshake(channel,marker)
                        tun = session.TunSession()
                        tun.service,tun.sock = True,channel
                        if explicit_stop:
                            tun.adapter_id = active.key
                        tun.image = self.root / 'AntiWall-runtime-demo' / session.PRIVATE_CORE_NAME
                        for mode in ('direct','rule'):
                            tun.configure({'group':source,'duplicate':source}, {'mode':mode}, [], {}, tun_apps={})
                        core.mount.assert_called_once()
                        if explicit_stop:
                            self.assertEqual(factory.return_value.interface, active.name)
                            tun.adapter_id = other.key
                            with self.assertRaisesRegex(RuntimeError, "不可更换"):
                                tun.configure({'group':source,'duplicate':source}, {'mode':'direct'}, [], {}, tun_apps={})
                            tun.__exit__(None,None,None)
                finally:
                    thread.join(6)
                self.assertFalse(thread.is_alive())
                self.assertEqual(len(seen),2)
                self.assertTrue(all(not p.exists() for p in seen))
                factory.return_value.__exit__.assert_called_once()
