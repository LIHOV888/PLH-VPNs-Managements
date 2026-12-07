import sys
import time
import unittest
from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'vpnmanager'))
import admin_bot
import telegram_bot


def message(sender=17, chat=17, context='private', text='/start'):
    return {'message': {'from': {'id': sender}, 'chat': {'type': context, 'id': chat}, 'text': text}}


def callback(data, sender=17, chat=17, context='private'):
    return {'callback_query': {'id': 'callback-id', 'from': {'id': sender}, 'data': data,
                               'message': {'chat': {'id': chat, 'type': context}, 'message_id': 100}}}


class AdminDashboard(unittest.TestCase):
    def setUp(self):
        self.bot = object.__new__(admin_bot.AdminBot)
        self.bot.data = {'owner': 17}
        self.bot.pending = None
        self.bot.jobs = {}
        self.bot.api = Mock()
        self.bot.readers = Mock()
        self.bot.writer = Mock()

    def test_strict_owner_and_private_chat_for_messages_and_callbacks(self):
        for update in (message(sender=4), message(context='group'), message(chat=9),
                       callback('action:online', sender=4), callback('action:online', context='group'),
                       callback('action:online', chat=9)):
            self.bot.update(update)
        self.bot.api.assert_not_called()
        self.bot.readers.submit.assert_not_called()
        self.bot.writer.submit.assert_not_called()

    def test_dashboard_is_styled_and_protected(self):
        self.bot.update(message())
        method, payload = self.bot.api.call_args.args
        self.assertEqual(method, 'sendMessage')
        self.assertTrue(payload['protect_content'])
        self.assertEqual(payload['parse_mode'], 'HTML')
        self.assertEqual(payload['chat_id'], 17)
        self.assertEqual(payload['reply_markup']['inline_keyboard'][0][0]['style'], 'success')

    def test_confirm_runs_mutating_action_once_without_echoing_password(self):
        self.bot.update(message(text='/password alice New-Password-123'))
        payload = self.bot.api.call_args.args[1]
        self.assertNotIn('New-Password-123', payload['text'])
        confirmation = payload['reply_markup']['inline_keyboard'][0][0]['callback_data']
        self.bot.writer.submit.assert_not_called()
        self.bot.update(callback(confirmation, sender=4))
        self.bot.writer.submit.assert_not_called()
        self.bot.update(callback(confirmation))
        self.bot.update(callback(confirmation))
        self.bot.writer.submit.assert_called_once_with(admin_bot.run_subprocess, 'password', 'alice New-Password-123')

    def test_expired_confirmation_does_not_queue_a_job(self):
        self.bot.pending = (time.monotonic() - 1, 'remove', 'alice', 'expired')
        self.bot.update(callback('confirm:expired'))
        self.bot.writer.submit.assert_not_called()

    def test_reads_use_separate_lane_and_results_escape_html(self):
        result = Future()
        self.bot.readers.submit.return_value = result
        self.bot.update(callback('action:online'))
        self.bot.readers.submit.assert_called_once_with(admin_bot.run_subprocess, 'online', '')
        self.bot.writer.submit.assert_not_called()
        result.set_result((True, 'Tag <unsafe> & text'))
        self.bot.send_results()
        self.assertIn('Tag &lt;unsafe&gt; &amp; text', self.bot.api.call_args.args[1]['text'])
        self.assertFalse(self.bot.jobs)

    def test_queue_limit(self):
        self.bot.jobs = {Future(): ('id', 'Job') for _ in range(admin_bot.JOB_CAPACITY)}
        self.bot.update(callback('action:online'))
        self.bot.readers.submit.assert_not_called()

    def test_worker_subprocess_receives_sensitive_arguments_only_through_stdin(self):
        with patch.object(admin_bot.subprocess, 'run',
                          return_value=SimpleNamespace(stdout='{"ok":true,"body":"Done"}')) as run:
            self.assertEqual(admin_bot.run_subprocess('password', 'alice SECRET'), (True, 'Done'))
        self.assertNotIn('SECRET', ' '.join(run.call_args.args[0]))
        self.assertIn('SECRET', run.call_args.kwargs['input'])
        self.assertNotIn('shell', run.call_args.kwargs)

    def test_legacy_admin_command_also_rejects_non_owner(self):
        bot = object.__new__(telegram_bot.Bot)
        bot.role, bot.data = 'admin', {'owner': 17}
        self.assertEqual(bot.command(25, '/help'), 'Access denied.')


class CertificateManagement(unittest.TestCase):
    def test_issue_uses_standalone_and_installs_a_renewal_hook(self):
        import manager
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            hook = Path(directory) / 'deploy' / '90-plhvpn'
            with patch.object(manager, 'CERTBOT_HOOK', hook), \
                 patch.object(manager, 'free_port') as free_port, \
                 patch.object(manager.shutil, 'which', return_value='/usr/bin/certbot'), \
                 patch.object(manager, 'run') as run, patch.object(manager, 'import_tls_cert') as install:
                self.assertEqual(manager.issue_tls_cert('VPN.Example.net', 'owner@example.net'), 'vpn.example.net')
            free_port.assert_called_once_with(80)
            self.assertIn('--standalone', run.call_args.args)
            self.assertIn('vpn.example.net', run.call_args.args)
            self.assertEqual(run.call_args.kwargs['env']['PLH_CERTBOT_ISSUING'], '1')
            lineage = install.call_args.kwargs['managed_lineage']
            self.assertEqual(install.call_args.args[0], manager.CERTBOT_LIVE / lineage / 'fullchain.pem')
            self.assertIn('"${PLH_CERTBOT_ISSUING:-0}"', hook.read_text(encoding='utf-8'))

    def test_renew_ignores_other_certbot_certificates(self):
        import manager

        lineage = 'plhvpn-' + 'a' * 20
        managed = manager.CERTBOT_LIVE / lineage
        with patch.object(manager, 'load', return_value={'tls_certbot_lineage': lineage}), \
             patch.object(manager, 'import_tls_cert') as install:
            manager.renew_tls_cert('/etc/letsencrypt/live/unrelated-domain')
            install.assert_not_called()
            manager.renew_tls_cert(str(managed))
        install.assert_called_once_with(managed / 'fullchain.pem', managed / 'privkey.pem',
                                        managed_lineage=lineage)


if __name__ == '__main__':
    unittest.main()
