"""Count authenticated sessions, independent of client ISP or tunnel transport."""
import csv
import datetime as dt
import base64
import accounts
import profile_links
import dropbear_state
import udp_runtime
import backup_links
import grp
import hmac
import pwd
import json
import re
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CONFIG_PATH = Path('/etc/vpnmanager/config.json')
_RATE_LOCK = threading.Lock()
_AUTH_FAILURES = {}
RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 60


def _rate_limited(client_ip):
    now = time.monotonic()
    with _RATE_LOCK:
        stamps = [ts for ts in _AUTH_FAILURES.get(client_ip, []) if now - ts < RATE_LIMIT_WINDOW]
        if stamps:
            _AUTH_FAILURES[client_ip] = stamps
        else:
            _AUTH_FAILURES.pop(client_ip, None)
        return len(stamps) >= RATE_LIMIT_MAX


def _record_failure(client_ip):
    now = time.monotonic()
    with _RATE_LOCK:
        stamps = [ts for ts in _AUTH_FAILURES.get(client_ip, []) if now - ts < RATE_LIMIT_WINDOW]
        stamps.append(now)
        if len(_AUTH_FAILURES) > 4096:
            _AUTH_FAILURES.clear()
        _AUTH_FAILURES[client_ip] = stamps


def _clear_failures(client_ip):
    with _RATE_LOCK:
        _AUTH_FAILURES.pop(client_ip, None)


def app_limit():
    try:
        value = json.loads(CONFIG_PATH.read_text()).get('online_app_limit', 2500)
    except FileNotFoundError:
        value = 2500
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 2147483647:
        raise ValueError('Invalid Online App limit')
    return value


STATUS_PATHS = (
    '/run/openvpn-server/vpnmanager.status',
    '/etc/openvpn/server/openvpn-status.log',
    '/etc/openvpn/openvpn-status.log',
)


def ssh_sessions(output):
    # Count one post-authentication process per connection; exclude priv/monitor
    # processes and the root server listener. New OpenSSH uses sshd-session.
    sessions = []
    for line in output.splitlines():
        match = re.search(r'^\s*sshd(?:-session)?: ([a-z_][a-z0-9_-]*)(?:@(?:pts/\d+|notty)\b|\s*$)', line)
        if match:
            sessions.append(match[1])
    return sessions


def openvpn_sessions(text):
    # OpenVPN status-version 2 uses CSV; version 3 uses tabs. Ignore headers,
    # routes and summary records, which used to be counted as clients.
    sessions = []
    for line in text.splitlines():
        row = next(csv.reader([line], delimiter='\t' if '\t' in line else ','))
        if row and row[0] == 'CLIENT_LIST' and len(row) >= 3:
            sessions.append(row[1])
    return sessions


def collect():
    result = subprocess.run(['ps', '-eo', 'args='], capture_output=True, text=True, check=True)
    try:
        group = grp.getgrnam('vpnmanager')
        managed = set(group.gr_mem) | {entry.pw_name for entry in pwd.getpwall() if entry.pw_gid == group.gr_gid}
    except KeyError:
        managed = set()
    ssh = [name for name in ssh_sessions(result.stdout) if name in managed]
    vpn = []
    source = None
    for filename in STATUS_PATHS:
        try:
            path = Path(filename)
            vpn = [name for name in openvpn_sessions(path.read_text()) if name in managed]
            source = {'path': filename, 'age_seconds': max(0, int(time.time() - path.stat().st_mtime))}
            # A stopped daemon can leave a stale status file behind.
            if source['age_seconds'] > 60:
                vpn = []
            break
        except FileNotFoundError:
            continue
    drop = [name for name, _ in dropbear_state.sessions() if name in managed]
    udp = [name for name in udp_runtime.sessions() if name in managed]
    return {'ssh': len(ssh), 'dropbear': len(drop), 'openvpn': len(vpn), 'udp': len(udp), 'total': len(ssh) + len(drop) + len(vpn) + len(udp),
            'users': {'ssh': ssh, 'dropbear': drop, 'openvpn': vpn, 'udp': udp}, 'openvpn_status': source}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split('?', 1)[0]
        if path.startswith('/backups/'):
            self.download_backup(path)
            return
        if path.startswith('/profiles/'):
            self.download_profile(path)
            return
        if path == '/checkuser':
            self.check_user()
            return
        if path == '/server/metrics':
            self.serve_metrics()
            return
        if path not in ('/server/online_app', '/server/online', '/online', '/health', '/udpserver/online', '/udpserver/online_app'):
            self.send_error(404, 'Unknown endpoint')
            return
        try:
            data = collect()
            if path == '/health':
                body = b'{"status":"ok"}'
            elif path.endswith('online_app'):
                # Preserve the legacy app's field names and string values.
                body = json.dumps({'onlines': str(data['total']), 'limite': str(app_limit())}).encode()
            else:
                body = str(data['total']).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json' if path.endswith(('online_app', 'health')) else 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.send_error(503, 'Session data is unavailable')

    def log_request(self, code='-', size='-'):
        if getattr(self, 'path', '').startswith(('/profiles/', '/backups/')):
            # Do not put bearer download tokens in the journal/access log.
            prefix = '/backups/' if self.path.startswith('/backups/') else '/profiles/'
            self.log_message('"%s %s[redacted] %s" %s %s', self.command, prefix, self.request_version, str(code), str(size))
        else:
            super().log_request(code, size)

    def do_HEAD(self):
        path = self.path.split('?', 1)[0]
        if path.startswith('/backups/'):
            self.download_backup(path, head=True)
        elif path.startswith('/profiles/'):
            self.download_profile(path, head=True)
        else:
            self.send_error(405, 'Use GET for this endpoint')

    def download_backup(self, path, head=False):
        source = backup_links.resolve(path)
        if source is None:
            self.send_error(404, 'Download link is invalid or expired')
            return
        with source.open('rb') as file:
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Disposition', 'attachment; filename="backup.vpnbak"')
            self.send_header('Content-Length', str(source.stat().st_size))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            if not head:
                while True:
                    block = file.read(1024 * 1024)
                    if not block:
                        break
                    self.wfile.write(block)

    def download_profile(self, path, head=False):
        body = profile_links.read(path)
        if body is None:
            self.send_error(404, 'Download link is invalid or expired')
            return
        filename = 'udp-ca.crt' if path.endswith('/udp-ca.crt') else 'client.ovpn'
        ctype = 'application/x-x509-ca-cert' if filename == 'udp-ca.crt' else 'application/x-openvpn-profile'
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def serve_metrics(self):
        try:
            config = json.loads(CONFIG_PATH.read_text()) if CONFIG_PATH.exists() else {}
            token = config.get('metrics_token', '')
            client_ip = self.client_address[0]
            auth = self.headers.get('Authorization', '')
            is_local = client_ip in ('127.0.0.1', '::1')
            authorized = (is_local and not token) or (bool(token) and auth.startswith('Bearer ') and hmac.compare_digest(auth[7:].strip(), token))
            if not authorized:
                self.send_error(403, 'Forbidden')
                return
            import tunnel
            data = collect()
            payload = {
                'onlines': data['total'],
                'protocols': {'ssh': data['ssh'], 'dropbear': data['dropbear'], 'openvpn': data['openvpn'], 'udp': data['udp']},
                'tunnel_stats': tunnel.read_stats(),
                'limite': app_limit(),
            }
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
        except (OSError, ValueError, subprocess.SubprocessError):
            self.send_error(503, 'Metrics unavailable')

    def check_user(self):
        client_ip = self.client_address[0]
        try:
            config = json.loads(CONFIG_PATH.read_text())
            if not config.get('checkuser'):
                self.send_error(404, 'Unknown endpoint')
                return
            if _rate_limited(client_ip):
                self.send_response(429)
                self.send_header('Retry-After', str(RATE_LIMIT_WINDOW))
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            header = self.headers.get('Authorization', '')
            if not header.startswith('Basic ') or len(header) > 2048:
                raise ValueError('Authentication required')
            username, secret = base64.b64decode(header[6:], validate=True).decode().split(':', 1)
            group = grp.getgrnam('vpnmanager')
            user = pwd.getpwnam(username)
            if username not in group.gr_mem and user.pw_gid != group.gr_gid:
                raise ValueError('Unknown account')
            if not accounts.verify_password(username, secret):
                raise ValueError('Invalid credentials')
            _clear_failures(client_ip)
            result = subprocess.run(['getent', 'shadow', username], capture_output=True, text=True, check=True)
            fields = result.stdout.split(':')
            record = accounts.load().get(username, {})
            if record.get('expires_at') is not None:
                expiry = dt.datetime.fromtimestamp(record['expires_at']).strftime('%Y-%m-%d %H:%M')
            elif fields[7]:
                expiry = (dt.date(1970, 1, 1) + dt.timedelta(days=int(fields[7]))).isoformat()
            else:
                expiry = 'Never'
            body = json.dumps({'username': username, 'connection_limit': record.get('limit', 1),
                               'expire_date': expiry}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
        except (ValueError, UnicodeError, KeyError):
            if self.headers.get('Authorization', ''):
                _record_failure(client_ip)
            self.send_response(401)
            self.send_header('WWW-Authenticate', 'Basic realm="CheckUser"')
            self.send_header('Content-Length', '0')
            self.end_headers()
        except (OSError, subprocess.SubprocessError):
            self.send_error(503, 'Account data is unavailable')


def serve(host, port):
    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128

        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(10)
            return connection, address

    server = Server((host, port), Handler)
    try:
        config = json.loads(CONFIG_PATH.read_text()) if CONFIG_PATH.exists() else {}
        pem = Path('/etc/vpnmanager/tls.pem')
        if config.get('online_tls') and pem.exists():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(pem))
            server.socket = context.wrap_socket(server.socket, server_side=True)
    except (OSError, ValueError, ssl.SSLError):
        pass
    server.serve_forever()
