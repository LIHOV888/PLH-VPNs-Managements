import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'vpnmanager'))
import accounts
import classic
import manager
import theme
import worker


class WorkerAndFixes(unittest.TestCase):
    def test_header_and_menu_show_plh_branding_and_worker_bar(self):
        ui = classic.Classic(manager)
        ui.color = False
        with patch.object(ui, 'active', return_value=False), \
             patch.object(ui, 'header') as header, patch.object(ui, 'pause'), \
             patch('builtins.input', side_effect=['36', '00']), \
             patch.object(ui, 'worker_hub') as hub, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            ui.menu()
        self.assertEqual(header.call_count, 2)
        hub.assert_called_once()
        self.assertIn('[36] PLH ALL-IN-ONE WORKER', output.getvalue())

    def test_configure_ssh_early_return_still_enables_service_and_run_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sshd_conf = root / 'sshd_config'
            sshd_conf.write_text('Port 2222\n')
            run_dir = root / 'run_sshd'
            calls = []
            config = {'ssh_port': 2222, 'ssh_bind': '127.0.0.1'}
            orig_path = manager.Path
            def fake_path(*parts):
                joined = '/'.join(map(str, parts))
                if joined == '/etc/vpnmanager/sshd_config':
                    return sshd_conf
                if joined == '/run/sshd':
                    return run_dir
                return orig_path(*parts)
            with patch.object(manager, 'Path', side_effect=fake_path), \
                 patch.object(manager, 'run', side_effect=lambda *a, **k: calls.append(a)):
                manager.configure_ssh(config, 2222, '127.0.0.1')
            self.assertTrue(run_dir.is_dir())
            self.assertIn(('systemctl', 'enable', '--now', 'vpnmanager-sshd'), calls)
            self.assertIn(('systemctl', 'restart', 'vpnmanager-sshd'), calls)

    def test_disconnect_handles_stale_openvpn_management_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            sock = Path(directory) / 'vpnmanager.mgmt'
            sock.write_text('')
            orig_path = manager.Path
            def fake_path(*parts):
                if '/'.join(map(str, parts)) == '/run/openvpn-server/vpnmanager.mgmt':
                    return sock
                return orig_path(*parts)
            fake_sock = Mock()
            fake_sock.__enter__ = Mock(return_value=fake_sock)
            fake_sock.__exit__ = Mock(return_value=False)
            fake_sock.connect.side_effect = ConnectionRefusedError('stale socket')
            with patch.object(manager, 'managed'), \
                 patch.object(manager.udp_runtime, 'sessions', return_value=[]), \
                 patch.object(manager.subprocess, 'run', return_value=SimpleNamespace(returncode=1)), \
                 patch.object(manager.dropbear_state, 'sessions', return_value=[]), \
                 patch.object(manager.socket, 'socket', return_value=fake_sock), \
                 patch.object(manager, 'Path', side_effect=fake_path):
                manager.disconnect('alice')
            fake_sock.connect.assert_called_once()

    def test_auto_deploy_rejects_duplicate_ports_before_touching_services(self):
        core = SimpleNamespace(
            load=lambda: dict(manager.DEFAULTS),
            save=Mock(),
            endpoint=manager.endpoint,
            port=manager.port,
            detect_public_ip=lambda: '203.0.113.10',
            configure_ssh=Mock(),
            configure=Mock(),
        )
        with self.assertRaisesRegex(ValueError, 'Port conflict'):
            worker.auto_deploy(core, profile='full', endpoint='203.0.113.10',
                               ssh_port=443, tls_port=443)
        core.configure_ssh.assert_not_called()
        core.configure.assert_not_called()

    def test_batch_create_csv_and_client_card(self):
        created_users = {}
        def create_user(name, days, secret=None, limit=1):
            created_users[name] = {'password': secret, 'limit': limit, 'days': days}
        core = SimpleNamespace(
            valid_user=manager.valid_user,
            validate_password=manager.validate_password,
            managed=lambda name: None if name in created_users else (_ for _ in ()).throw(ValueError('not managed')),
            users=lambda: sorted(created_users),
            create_user=create_user,
            capture=lambda *args: f'{args[2]}:$hash:0:0:0:0:0:20000:',
            load=lambda: {**manager.DEFAULTS, 'endpoint': 'vpn.example.com', 'enabled': ['openvpn', 'tunnel', 'tls', 'udp', 'online'],
                          'checkuser': True, 'udp_port': 36712, 'proxy_listeners': [{'port': 80, 'backends': ['ssh', 'openvpn']}]},
        )
        with patch.object(accounts, 'update'), contextlib.redirect_stdout(io.StringIO()):
            batch = worker.batch_create_users(core, 'vip', 2, days=15, limit=2, secret='Secret123')
        self.assertEqual([item['username'] for item in batch], ['vip1', 'vip2'])
        with patch.object(accounts, 'load', return_value={k: {'password': v['password'], 'limit': v['limit']} for k, v in created_users.items()}):
            csv_text = worker.export_accounts_csv(core)
            self.assertIn('vip1,Secret123,2,', csv_text)
            card = worker.client_card(core, 'vip1')
            self.assertIn(theme.APP_NAME, card)
            self.assertIn('vip1', card)
            self.assertIn('Secret123', card)
            self.assertIn('http://vpn.example.com:81/checkuser', card)
            imported = worker.import_accounts_csv(core, 'username,password,limit,days\nvip3,Pass456,3,10\n')
            self.assertEqual(imported, ['vip3'])

    def test_blueprint_passes_complete_listener_layout_to_deploy(self):
        listeners = [{'port': 2086, 'backends': ['ssh'], 'banner': 'Ready'},
                     {'port': 8880, 'backends': ['ssh', 'openvpn'], 'default': 'openvpn'}]
        data = {'schema': 1, 'proxy_listeners': listeners, 'tls_backend': 'tunnel',
                'tls_tunnel_port': 8880, 'with_watchdog': False, 'with_bbr': True}
        with patch.object(worker, 'auto_deploy') as deploy:
            worker.deploy_blueprint(manager, json.dumps(data))
        options = deploy.call_args.kwargs
        self.assertEqual(options['listeners'], listeners)
        self.assertEqual(options['tls_backend'], 'tunnel')
        self.assertEqual(options['settings']['tls_tunnel_port'], 8880)
        self.assertFalse(options['with_watchdog'])
        self.assertTrue(options['with_bbr'])

    def test_worker_status_checks_udp_openvpn_listener(self):
        core = SimpleNamespace(load=lambda: {'openvpn_proto': 'udp', 'openvpn_port': 1194},
                               capture=lambda *args: 'udp UNCONN 0 0 0.0.0.0:1194 0.0.0.0:*')
        with patch.object(worker, 'expected_units', return_value=[('openvpn', 'openvpn-server@vpnmanager')]), \
             patch.object(worker.subprocess, 'run', return_value=SimpleNamespace(stdout='active', returncode=0)):
            status = worker.worker_status(core)
        self.assertTrue(status['workers'][0]['listening'])

    def test_watchdog_restarts_failed_workers_and_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'watchdog.log'
            calls = []
            core = SimpleNamespace(
                load=lambda: {**manager.DEFAULTS, 'enabled': ['tunnel', 'udp']},
                run=lambda *args: calls.append(args),
            )
            with patch.object(worker, 'WATCHDOG_LOG', log), \
                 patch.object(worker, 'expected_units', return_value=[('tunnel', 'vpnmanager-tunnel'), ('udp', 'vpnmanager-udp')]), \
                 patch.object(worker.subprocess, 'run', side_effect=[SimpleNamespace(returncode=0), SimpleNamespace(returncode=3)]):
                result = worker.run_watchdog(core)
            self.assertEqual(result['checked'], 2)
            self.assertEqual(result['restarted'], ['vpnmanager-udp'])
            self.assertEqual(calls, [('systemctl', 'restart', 'vpnmanager-udp')])
            self.assertIn('Recovered udp (vpnmanager-udp)', log.read_text())


if __name__ == '__main__':
    unittest.main()
