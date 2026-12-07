"""Private Telegram dashboard and bounded subprocess jobs for the configured owner."""
import html
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from urllib.error import URLError

from telegram_bot import Bot


# Button labels, optional input, and whether the job changes the server.
ACTIONS = {
    'online': ('Online sessions', None, False),
    'health': ('Worker health', None, False),
    'verify': ('Verify stack', None, False),
    'diagnostics': ('Server diagnostics', None, False),
    'users': ('List accounts', None, False),
    'card': ('Client connection card', 'username', False),
    'create': ('Create account', 'username password days connection_limit', True),
    'trial': ('Create trial', 'validity_minutes', True),
    'batch': ('Batch create', 'prefix count days connection_limit', True),
    'password': ('Change password', 'username new_password', True),
    'renew': ('Renew account', 'username days', True),
    'limit': ('Change connection limit', 'username connection_limit', True),
    'lock': ('Lock account', 'username', True),
    'unlock': ('Unlock account', 'username', True),
    'disconnect': ('Disconnect sessions', 'username', True),
    'remove': ('Delete account', 'username', True),
    'services': ('Service controls', 'service start|stop|restart', True),
    'logs': ('Service logs', 'service', False),
    'protocol': ('Configure VPN listener', 'service port', True),
    'proxy': ('Configure WebSocket', 'port ssh|openvpn|both', True),
    'tls-info': ('TLS certificate', None, False),
    'tls-issue': ("Issue Let's Encrypt certificate", 'domain email', True),
    'banner': ('Set SSH login banner', 'message', True),
    'deploy': ('Auto setup', 'fast|full', True),
    'watchdog': ('Watchdog', 'on|off', True),
    'limiter': ('Connection limiter', 'on|off', True),
    'ufw': ('Sync UFW rules', None, True),
    'blueprint': ('Export blueprint', None, False),
    'backup': ('Create local backup', None, True),
    'backups': ('List local backups', None, False),
    'prune': ('Prune old backups', 'keep_count', True),
    'schedule': ('Daily backup schedule', 'keep_count|off', True),
    'restore': ('Restore local backup', 'filename', True),
    'speed': ('Run speed test', None, False),
    'traffic': ('Network traffic', None, False),
    'torrent': ('Torrent filter', 'on|off', True),
}

PANELS = {
    'accounts': ('Accounts', ('users', 'card', 'create', 'trial', 'batch', 'password', 'renew',
                              'limit', 'lock', 'unlock', 'disconnect', 'remove')),
    'workers': ('VPN workers', ('health', 'verify', 'services', 'logs', 'protocol', 'proxy', 'tls-info', 'tls-issue',
                                  'deploy', 'watchdog', 'limiter', 'ufw', 'blueprint')),
    'backups': ('Backups and maintenance', ('backup', 'backups', 'restore', 'prune', 'schedule', 'diagnostics', 'speed',
                                                        'traffic', 'banner', 'torrent')),
}

SERVICE_ALIASES = {'ssh': 'vpnmanager-sshd', 'admission': 'vpnmanager-admission',
                   'watchdog': 'vpnmanager-watchdog.timer', 'limiter': 'vpnmanager-limiter.timer'}
TIME_TO_CONFIRM = 180
JOB_CAPACITY = 6
MAX_RESULT = 12000


def button(text, callback, style=None):
    result = {'text': text, 'callback_data': callback}
    if style:
        result['style'] = style
    return result


HOME = button('‹ Dashboard', 'panel:home')


def private_owner(owner, sender, chat):
    return sender == owner and chat.get('type') == 'private' and chat.get('id') == owner


class AdminBot(Bot):
    def __init__(self, manager):
        super().__init__(manager, 'admin')
        self.pending = None
        self.jobs = {}
        self.readers = ThreadPoolExecutor(max_workers=2, thread_name_prefix='vpn-read')
        self.writer = ThreadPoolExecutor(max_workers=1, thread_name_prefix='vpn-change')

    def send(self, title, body='', rows=None, monospace=False, edit=None):
        text = '<b>' + html.escape(title) + '</b>'
        if body:
            safe_body = html.escape(body)
            text += '\n\n' + ('<pre>' + safe_body + '</pre>' if monospace else safe_body)
        payload = {'chat_id': self.data['owner'], 'text': text, 'parse_mode': 'HTML',
                   'link_preview_options': {'is_disabled': True},
                   'reply_markup': {'inline_keyboard': rows or [[HOME]]}}
        if edit:
            try:
                self.api('editMessageText', {**payload, 'message_id': edit})
                return
            except URLError as error:
                if getattr(error, 'code', None) != 400:
                    raise
                # The original dashboard may be inaccessible or unchanged.
        self.api('sendMessage', {**payload, 'protect_content': True})

    def show(self, panel, message_id=None):
        self.pending = None
        if panel == 'home':
            self.send('🛡 PLH VPN PANEL', 'Private VPN administration', [
                [button('● Online sessions', 'action:online', 'success'),
                 button('Worker health', 'action:health', 'primary')],
                [button('Accounts', 'panel:accounts'), button('VPN workers', 'panel:workers')],
                [button('Backups and maintenance', 'panel:backups')]], edit=message_id)
            return
        title, actions = PANELS[panel]
        options = [button(ACTIONS[key][0], 'action:' + key, 'danger' if key == 'remove' else None)
                   for key in actions]
        rows = [options[index:index + 2] for index in range(0, len(options), 2)]
        self.send(title, rows=rows + [[HOME]], edit=message_id)

    def select(self, action, args=None):
        title, prompt, changes = ACTIONS[action]
        if prompt and args is None:
            self.pending = (time.monotonic() + TIME_TO_CONFIRM, action, None, None)
            hint = ''
            if action in ('services', 'logs'):
                hint = '\nServices: ssh, openvpn, tunnel, tls, online, udp, dropbear, sslh, squid, badvpn, xui, admission, watchdog, limiter.'
            self.send(title, 'Send: ' + prompt + hint)
        elif changes:
            stamp = secrets.token_urlsafe(12)
            self.pending = (time.monotonic() + TIME_TO_CONFIRM, action, args or '', stamp)
            fields = (args or '').split()
            if action in ('create', 'password', 'banner'):
                fields = fields[:1] if action != 'banner' else []
            target = ' · '.join(fields)[:180]
            summary = (target + '\n\n' if target else '') + 'Confirm this server change within 3 minutes.'
            if action == 'tls-issue':
                summary += "\n\nPort 80 must be free and reachable. Confirming accepts the Let's Encrypt subscriber agreement."
            self.send(title, summary, [
                [button('Confirm', 'confirm:' + stamp, 'danger' if action in ('remove', 'prune', 'restore') else 'success'),
                 button('Cancel', 'panel:home')]])
        else:
            self.pending = None
            self.enqueue(action, args or '')

    def enqueue(self, action, args):
        if len(self.jobs) >= JOB_CAPACITY:
            self.send('Worker queue is full', 'Wait for a running job to finish, then retry.')
            return
        title, _, changes = ACTIONS[action]
        lane = self.writer if changes else self.readers
        job_id = secrets.token_hex(3)
        future = lane.submit(run_subprocess, action, args)
        self.jobs[future] = (job_id, title)
        self.send(title, f'Job {job_id} queued.')

    def send_results(self):
        for future, (job_id, title) in list(self.jobs.items()):
            if not future.done():
                continue
            del self.jobs[future]
            try:
                ok, body = future.result()
            except (OSError, ValueError, subprocess.SubprocessError):
                ok, body = False, 'The worker could not finish. Check the server state before retrying.'
            body = body.strip() or 'Completed.'
            if len(body) > MAX_RESULT:
                body = body[:MAX_RESULT] + '\n[Output shortened. Use the server CLI for the complete output.]'
            for start in range(0, len(body), 1600):
                try:
                    self.send(f'{"✓" if ok else "⚠"} Job {job_id} · {title}',
                              body[start:start + 1600], monospace=True)
                except (OSError, ValueError):
                    print(f'Unable to deliver result for bot job {job_id}.', flush=True)
                    break

    def update(self, update):
        owner = self.data['owner']
        if 'callback_query' in update:
            callback = update['callback_query']
            message = callback.get('message', {})
            if not private_owner(owner, callback.get('from', {}).get('id'), message.get('chat', {})):
                return
            self.api('answerCallbackQuery', {'callback_query_id': callback['id']})
            kind, _, value = callback.get('data', '').partition(':')
            if kind == 'panel' and (value == 'home' or value in PANELS):
                self.show(value, message.get('message_id'))
            elif kind == 'action' and value in ACTIONS:
                self.select(value)
            elif kind == 'confirm' and self.pending:
                expires, action, args, stamp = self.pending
                if expires >= time.monotonic() and value == stamp:
                    self.pending = None
                    self.enqueue(action, args)
                else:
                    self.send('Confirmation expired or superseded', 'Open the action again to continue.')
            return

        message = update.get('message', {})
        if not private_owner(owner, message.get('from', {}).get('id'), message.get('chat', {})):
            return
        value = message.get('text', '').strip()
        if not value:
            return
        if value.startswith('/'):
            command, _, args = value.partition(' ')
            command = command[1:].split('@', 1)[0].lower()
            self.pending = None
            if command in ('start', 'help', 'menu', 'cancel'):
                self.show('home')
            elif command in ('status', 'restart') or command in ACTIONS:
                if command == 'restart':
                    command, args = 'services', args + ' restart' if args else ''
                if command == 'status':
                    command = 'online'
                self.select(command, args.strip() or None)
            else:
                self.send('Unknown command', 'Open /menu for the available controls.')
            return
        if self.pending:
            expires, action, _, stamp = self.pending
            if expires >= time.monotonic() and stamp is None:
                self.select(action, value)
                return
        self.send('Open the dashboard', 'Choose a tool or send /menu.')

    def run(self):
        offset_path = self.m.STATE / 'bot-offset-admin'
        offset = int(offset_path.read_text()) if offset_path.exists() else 0
        try:
            self.api('setMyCommands', {'scope': {'type': 'chat', 'chat_id': self.data['owner']}, 'commands': [
                {'command': 'menu', 'description': 'Open the VPN dashboard'},
                {'command': 'status', 'description': 'Show active sessions'},
                {'command': 'health', 'description': 'Show VPN worker health'},
                {'command': 'cancel', 'description': 'Cancel the current prompt'}]})
        except (OSError, ValueError):
            print('Could not register Telegram menu commands.', flush=True)
        try:
            while True:
                self.send_results()
                try:
                    updates = self.api('getUpdates', {'offset': offset, 'timeout': 2 if self.jobs else 25,
                                                      'allowed_updates': ['message', 'callback_query']})
                    for update in updates:
                        offset = update['update_id'] + 1
                        self.m.write(offset_path, str(offset))
                        try:
                            self.update(update)
                        except (OSError, ValueError, KeyError):
                            print('Admin bot could not process a Telegram update.', flush=True)
                except (OSError, ValueError, KeyError):
                    print('Admin bot request failed; retrying.', flush=True)
                    time.sleep(3)
        finally:
            self.readers.shutdown(wait=False)
            self.writer.shutdown(wait=False)


def run_subprocess(action, args):
    result = subprocess.run(
        [sys.executable, '-B', str(Path(__file__).resolve())],
        input=json.dumps({'action': action, 'args': args}),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding='utf-8', check=True,
        env={**os.environ, 'PYTHONIOENCODING': 'utf-8', 'NO_COLOR': '1'})
    response = json.loads(result.stdout)
    return response['ok'], response['body']


def run_action(manager, action, args):
    import accounts
    import extras
    import private_backup
    import speed_test
    import worker

    _, prompt, changes = ACTIONS[action]
    values = [args.strip()] if action == 'banner' and args.strip() else args.split()
    if len(values) != len(prompt.split() if prompt else []):
        raise ValueError('Use: ' + prompt if prompt else 'This tool takes no arguments.')
    with manager.manager_lock(blocking=True) if changes else nullcontext():
        if action == 'online':
            counts = manager.collect()
            return '\n'.join(f'{label:<12} {counts.get(key, 0)}' for key, label in (
                ('total', 'Total'), ('ssh', 'SSH'), ('dropbear', 'Dropbear'), ('openvpn', 'OpenVPN'), ('udp', 'Hysteria UDP')))
        if action == 'verify':
            checks = worker.verify_stack(manager)
            return '\n'.join(f'{"PASS" if row["ok"] else "FAIL"} {row["name"]}: {row["detail"]}'
                             for row in checks) or 'No configured workers to verify.'
        if action == 'diagnostics':
            from contextlib import redirect_stdout
            from io import StringIO
            with redirect_stdout(StringIO()) as output:
                manager.diagnostics(manager.load())
            return output.getvalue()
        if action == 'disconnect':
            manager.managed(values[0])
            manager.disconnect(values[0])
            return 'Disconnected sessions for ' + values[0]
        if action in ('services', 'logs'):
            service = values[0].lower()
            unit = SERVICE_ALIASES.get(service) or manager.SERVICES.get(service)
            if not unit:
                raise ValueError('Choose a managed VPN service.')
            if action == 'logs':
                return worker.tail_logs(manager, unit, lines=25)
            operation = values[1].lower()
            if operation not in ('start', 'stop', 'restart'):
                raise ValueError('Use start, stop or restart.')
            manager.run('systemctl', operation, unit)
            config = manager.load()
            paused = set(config.get('watchdog_paused_units', []))
            if operation == 'stop':
                paused.add(unit)
            else:
                paused.discard(unit)
            config['watchdog_paused_units'] = sorted(paused)
            manager.save(config)
            return f'{service}: {operation} completed.'
        if action == 'protocol':
            from udp_runtime import configure as configure_udp
            service, number = values[0].lower(), manager.port(values[1])
            config = manager.load()
            if service == 'ssh':
                manager.configure_ssh(config, number)
            elif service in ('dropbear', 'sslh', 'badvpn'):
                getattr(extras, service)(manager, config, number)
            elif service == 'udp':
                configure_udp(manager, config, number)
            elif service in ('openvpn', 'tls', 'online', 'squid'):
                manager.configure(service, config, number)
            else:
                raise ValueError('Choose ssh, dropbear, sslh, badvpn, udp, openvpn, tls, online or squid.')
            return f'{service} configured on port {number}.'
        if action == 'proxy':
            config = manager.load()
            modes = {'ssh': ['ssh'], 'openvpn': ['openvpn'], 'both': ['ssh', 'openvpn']}
            if values[1] not in modes:
                raise ValueError('Use ssh, openvpn or both.')
            if values[1] != 'ssh' and config.get('openvpn_proto') == 'udp':
                raise ValueError('OpenVPN WebSocket requires TCP OpenVPN.')
            manager.configure_proxy(config, manager.port(values[0]), modes[values[1]])
            return 'WebSocket listener configured.'
        if action == 'tls-info':
            return manager.tls_info()
        if action == 'tls-issue':
            return 'Installed certificate for ' + manager.issue_tls_cert(*values)
        if action == 'banner':
            import login_banner
            login_banner.apply(manager, values[0])
            return 'SSH login banner updated.'
        if action == 'deploy':
            worker.auto_deploy(manager, profile=values[0].lower())
            return 'Auto setup finished. Open Verify stack to check worker health.'
        if action in ('watchdog', 'limiter', 'torrent'):
            if values[0] not in ('on', 'off'):
                raise ValueError('Use on or off.')
            toggle = {'watchdog': worker.configure_watchdog, 'limiter': extras.limiter, 'torrent': extras.torrent}[action]
            toggle(manager, values[0] == 'on')
            return f'{ACTIONS[action][0]}: {values[0].upper()}'
        if action == 'ufw':
            rules = worker.sync_firewall(manager)
            return 'Allowed: ' + ', '.join(rules) if rules else 'UFW is inactive.'
        if action == 'blueprint':
            return worker.export_blueprint(manager)
        if action == 'backups':
            files = [path.name for path in (manager.STATE / 'backups').glob('vpnmanager-*.tar.gz')
                     if path.is_file() and not path.is_symlink()]
            return '\n'.join(sorted(files, reverse=True)) or 'No local backups.'
        if action == 'restore':
            name = values[0]
            path = manager.STATE / 'backups' / name
            if not re.fullmatch(r'vpnmanager-[A-Za-z0-9_-]+\.tar\.gz', name) or path.is_symlink() or not path.is_file():
                raise ValueError('Choose a local archive from List local backups.')
            private_backup.restore(manager, path, preserve_admin_bot=True)
            return 'Local backup restored. Open Verify stack to check worker health.'
        if action == 'schedule':
            keep = None if values[0] == 'off' else int(values[0])
            private_backup.configure_schedule(manager, keep)
            return 'Daily backups disabled.' if keep is None else f'Daily backups enabled. Keep latest {keep}.'
        if action == 'prune':
            return f'Pruned {private_backup.prune_backups(manager, int(values[0]))} old backups.'
        if action == 'speed':
            down, up = speed_test.measure()
            return f'Download: {down:.1f} Mbps\nUpload: {up:.1f} Mbps'
        if action == 'traffic':
            lines = Path('/proc/net/dev').read_text().splitlines()[2:]
            rows = ['Interface       RX MiB       TX MiB']
            for line in lines:
                interface, counters = line.split(':', 1)
                columns = counters.split()
                rows.append(f'{interface.strip():<13} {int(columns[0]) / 2**20:>9.1f} {int(columns[8]) / 2**20:>12.1f}')
            return '\n'.join(rows)
        bot = Bot(manager, 'admin')
        owner = bot.data['owner']
        if action == 'trial':
            minutes = int(values[0])
            if not 1 <= minutes <= 10080:
                raise ValueError('Trial validity must be between 1 and 10080 minutes.')
            name, password = 't' + secrets.token_hex(5), secrets.token_urlsafe(12)
            manager.create_user(name, minutes // 1440 + 2, secret=password)
            accounts.update(name, created_by='bot-admin', trial=True, expires_at=int(time.time()) + minutes * 60)
            return worker.client_card(manager, name)
        return bot.command(owner, '/' + action + (' ' + args if args else ''))


def main():
    # The only stdout payload is JSON. Service subprocess output stays outside the reply.
    with os.fdopen(os.dup(sys.stdout.fileno()), 'w', encoding='utf-8') as reply:
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        try:
            import manager
            manager.root()
            request = json.load(sys.stdin)
            body = run_action(manager, request['action'], request['args'])
            result = {'ok': True, 'body': body}
        except ValueError as error:
            result = {'ok': False, 'body': str(error)[:400]}
        except (OSError, KeyError, subprocess.SubprocessError):
            result = {'ok': False, 'body': 'The server could not complete the job. Check the VPN service logs.'}
        json.dump(result, reply, ensure_ascii=True)


if __name__ == '__main__':
    main()
