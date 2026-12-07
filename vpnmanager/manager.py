#!/usr/bin/env python3
"""PLH VPNs Management 2027 (PLH VPN PANEL) CLI for Ubuntu 20.04+ and Debian 12+."""
import argparse
import asyncio
import contextlib
import datetime as dt
import fcntl
import getpass
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import subprocess
import sys
import accounts
import time
import signal
import dropbear_state
import profile_links
import shared_keys
import proxy_config
import udp_runtime
import login_banner
import theme
import worker
from urllib.request import urlopen
from urllib.error import URLError

import admission
from online import collect, serve as online_serve
from tunnel import serve_listeners as tunnel_serve

CONFIG = Path('/etc/vpnmanager/config.json')
STATE = Path('/var/lib/vpnmanager')
CERTBOT_LIVE = Path('/etc/letsencrypt/live')
CERTBOT_HOOK = Path('/etc/letsencrypt/renewal-hooks/deploy/90-plhvpn')
GROUP = 'vpnmanager'
DEFAULTS = {'host': '0.0.0.0', 'ssh_port': 22, 'tunnel_port': 80, 'tls_port': 443,
            'online_port': 81, 'online_app_limit': 2500, 'squid_port': 3128, 'openvpn_port': 1194,
            'endpoint': '', 'openvpn_key_source': 'shared', 'squid_networks': ['127.0.0.1/32'], 'enabled': []}
SERVICES = {'tunnel': 'vpnmanager-tunnel', 'tls': 'vpnmanager-tls',
            'online': 'vpnmanager-online', 'squid': 'squid',
            'openvpn': 'openvpn-server@vpnmanager', 'dropbear': 'vpnmanager-dropbear',
            'sslh': 'vpnmanager-sslh', 'badvpn': 'vpnmanager-badvpn',
            'udp': 'vpnmanager-udp', 'xui': 'x-ui'}


def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, text=True, **kwargs)


def capture(*args):
    return run(*args, capture_output=True).stdout.strip()


def root():
    if os.geteuid() != 0:
        raise ValueError('Run this command as root (sudo vpnmanager).')


def load():
    return {**DEFAULTS, **json.loads(CONFIG.read_text())} if CONFIG.exists() else dict(DEFAULTS)


def write(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.new')
    temp.write_text(text)
    temp.chmod(mode)
    os.replace(temp, path)


def save(config):
    write(CONFIG, json.dumps(config, indent=2) + '\n')


def backup(path):
    path = Path(path)
    if path.exists():
        dest = STATE / 'backups' / (path.name + '.before-vpnmanager')
        if not dest.exists():
            shutil.copy2(path, dest)


def service_unit(name, command, extra=''):
    write('/etc/systemd/system/' + name + '.service', f'''[Unit]
Description=PLH VPN PANEL {name}
After=network.target
[Service]
Type=simple
ExecStart={command}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
{extra}
[Install]
WantedBy=multi-user.target
''', 0o644)


def initialize():
    root()
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / 'backups').mkdir(exist_ok=True)
    try:
        grp.getgrnam(GROUP)
    except KeyError:
        run('groupadd', '--system', GROUP)
    if not CONFIG.exists():
        save(dict(DEFAULTS))
    if not Path('/etc/vpnmanager/banner').exists():
        write('/etc/vpnmanager/banner', '', 0o644)
    admission.install(sys.modules[__name__])
    service_unit('vpnmanager-online', '/usr/local/bin/vpnmanager serve-online')
    service_unit('vpnmanager-tunnel', '/usr/local/bin/vpnmanager serve-tunnel')
    service_unit('vpnmanager-tls', '/usr/bin/stunnel /etc/vpnmanager/stunnel.conf')
    # A private service instance avoids changing the administrator's SSH listener.
    service_unit('vpnmanager-sshd', '/usr/sbin/sshd -D -f /etc/vpnmanager/sshd_config',
                 'ExecStartPre=/usr/bin/install -d -m 0755 /run/sshd\nReadWritePaths=/run')
    write('/etc/systemd/system/vpnmanager-expire.service', '''[Unit]
Description=Disconnect expired VPN Manager accounts
[Service]
Type=oneshot
ExecStart=/usr/local/bin/vpnmanager expire
''', 0o644)
    write('/etc/systemd/system/vpnmanager-expire.timer', '''[Unit]
Description=Check VPN Manager account expiry every minute
[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
''', 0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', 'vpnmanager-expire.timer')
    print('Initialized. Existing administrator SSH and firewall settings are preserved.')


def valid_user(username):
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,30}', username):
        raise ValueError('Use 1-31 lowercase letters, digits, underscores or hyphens; start with a letter.')
    return username


def users():
    members = set(grp.getgrnam(GROUP).gr_mem)
    gid = grp.getgrnam(GROUP).gr_gid
    return [entry.pw_name for entry in pwd.getpwall() if entry.pw_name in members or entry.pw_gid == gid]


def managed(username):
    valid_user(username)
    if username not in users():
        raise ValueError('This account is not managed by VPN Manager.')


def validate_password(value):
    if not isinstance(value, str) or not value or any(char in value for char in ':\r\n\0'):
        raise ValueError('Use at least 1 character, without colons, NUL or newlines.')
    return value


def set_password(username, value):
    valid_user(username)
    validate_password(value)
    # Apply the requested policy only to this account, not the host PAM policy.
    run('chpasswd', '-c', 'SHA512', input=f'{username}:{value}\n')
    accounts.update(username, password=value)


def password(username):
    first = validate_password(getpass.getpass('New password: '))
    if first != getpass.getpass('Repeat password: '):
        raise ValueError('Passwords do not match.')
    set_password(username, first)


def expiry(username, days):
    if not 1 <= days <= 3650:
        raise ValueError('Validity must be between 1 and 3650 days.')
    date = dt.date.today() + dt.timedelta(days=days)
    run('chage', '-E', date.isoformat(), username)
    accounts.update(username, expires_at=None)
    print(f'{username} expires on {date} (server date).')


def create_user(username, days, secret=None, limit=1):
    valid_user(username)
    try:
        pwd.getpwnam(username)
    except KeyError:
        pass
    else:
        raise ValueError('That system account already exists.')
    # No shell access; SSH TCP forwarding uses -N and the dedicated SSH service.
    run('useradd', '-M', '-g', GROUP, '-s', '/usr/sbin/nologin', username)
    try:
        if secret is None:
            password(username)
        else:
            set_password(username, secret)
        expiry(username, days)
        accounts.update(username, limit=limit)
    except BaseException:
        run('userdel', username)
        accounts.remove(username)
        raise
    print('Account created. SSH clients must use forwarding / no-session mode.')


def disconnect(username):
    managed(username)
    if username in udp_runtime.sessions():
        # Hysteria v1 has no per-client disconnect API. Reconnect valid UDP users.
        run('systemctl', 'restart', SERVICES['udp'])
        print('UDP restarted to revoke this session; other UDP clients may reconnect.')
    result = subprocess.run(['pkill', '-TERM', '-u', username], check=False)
    if result.returncode not in (0, 1):
        raise ValueError('Unable to disconnect SSH sessions.')
    for owner, pid in dropbear_state.sessions():
        if owner == username:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    # OpenVPN runs as nobody, so disconnect it via the local management socket.
    sockpath = '/run/openvpn-server/vpnmanager.mgmt'
    if Path(sockpath).exists():
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(3)
                connection.connect(sockpath)
                connection.recv(4096)
                connection.sendall(f'kill {username}\nquit\n'.encode())
                connection.recv(4096)
        except OSError:
            pass


def expire_portable():
    # getent works on Python 3.8 through 3.13+, without the removed spwd module.
    records = accounts.load()
    config = load()
    purge_hours = int(config.get('trial_autopurge_hours', 0) or 0)
    now = time.time()
    for username in users():
        fields = capture('getent', 'shadow', username).split(':')
        record = records.get(username, {})
        if accounts.expired(record, fields, now) or fields[1].startswith(('!', '*')):
            if not fields[1].startswith(('!', '*')):
                run('usermod', '-L', username)
            try:
                disconnect(username)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            expiry = record.get('expires_at')
            if purge_hours > 0 and record.get('trial') and expiry is not None and now - expiry >= purge_hours * 3600:
                try:
                    run('userdel', username)
                    accounts.remove(username)
                except (OSError, subprocess.SubprocessError):
                    pass
    profile_links.cleanup()
    import backup_links
    backup_links.cleanup()


def enforce_limits():
    admission.enforce(sys.modules[__name__])


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError('Port must be between 1 and 65535.')
    return number


def free_port(number, protocol='tcp'):
    # Check both IPv4 and IPv6 listeners, including systemd socket activation.
    flag = '-lun' if protocol == 'udp' else '-ltn'
    if capture('ss', '-H', flag, 'sport', '=', str(number)):
        raise ValueError(f'{protocol.upper()} port {number} is in use. Stop its owner or choose another port.')


def service_logs(unit, since):
    return capture('journalctl', '-u', unit, '--since', '@' + str(since), '-n', '40', '--no-pager', '-o', 'cat')


def wait_listener(name, unit, number, since, protocol=None):
    protocol = protocol or ('UDP' if name == 'udp' else 'TCP')
    timeout = 45 if name == 'udp' else 20
    began = time.monotonic()
    deadline = began + timeout
    report = began + 5
    while True:
        if capture('ss', '-H', '-lun' if protocol == 'UDP' else '-ltn', 'sport', '=', str(number)):
            return
        state = capture('systemctl', 'show', unit, '--property=ActiveState', '--value')
        now = time.monotonic()
        if state in ('failed', 'inactive') or now >= deadline:
            details = service_logs(unit, since)
            raise ValueError(f'{name} did not open {protocol} {number} (service: {state or "unknown"}).\n{details}')
        if now >= report:
            print(f'Waiting for {protocol} {number}... {int(now - began)}s / {timeout}s', flush=True)
            report = now + 5
        time.sleep(.2)


def restart_service(name, config):
    unit = SERVICES[name]
    since = int(time.time())
    try:
        run('systemctl', 'restart', unit)
        run('systemctl', 'is-active', '--quiet', unit)
    except subprocess.CalledProcessError:
        details = service_logs(unit, since)
        raise ValueError(f'{name} failed to start.\n{details}') from None
    numbers = [entry['port'] for entry in proxy_config.listeners(config, configured=True)] if name == 'tunnel' else [config[name + '_port']]
    protocol = 'UDP' if (name == 'udp' or (name == 'openvpn' and config.get('openvpn_proto') == 'udp')) else 'TCP'
    if name in ('online', 'openvpn', 'tunnel', 'udp'):
        for number in numbers:
            wait_listener(name, unit, number, since, protocol=protocol)
    return protocol, numbers


def start(name, config):
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', SERVICES[name])
    protocol, numbers = restart_service(name, config)
    config['enabled'] = sorted(set(config['enabled']) | {name})
    save(config)
    print(f'{name} started on {protocol} {", ".join(map(str, numbers))}. Allow these ports in your host/provider firewall.')


def configure_ssh(config, number, bind=None):
    bind = bind or config.get('ssh_bind', '127.0.0.1')
    ipaddress.ip_address(bind)
    Path('/run/sshd').mkdir(mode=0o755, exist_ok=True)
    if number == config['ssh_port'] and bind == config.get('ssh_bind', '127.0.0.1') and Path('/etc/vpnmanager/sshd_config').exists():
        run('systemctl', 'enable', '--now', 'vpnmanager-sshd')
        run('systemctl', 'restart', 'vpnmanager-sshd')
        return
    free_port(number)
    run('ssh-keygen', '-A')
    host_keys = ''.join(
        f'HostKey /etc/vpnmanager/{name}\n'
        for name in ('ssh_host_ed25519_key', 'ssh_host_rsa_key', 'ssh_host_ecdsa_key')
        if Path('/etc/vpnmanager', name).exists()
    )
    text = f'''Port {number}
ListenAddress {bind}
Banner /etc/vpnmanager/banner
PidFile /run/vpnmanager-sshd.pid
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AllowGroups {GROUP}
AllowTcpForwarding yes
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitTTY no
ForceCommand /bin/false
ClientAliveInterval 60
ClientAliveCountMax 3
Subsystem sftp internal-sftp
{host_keys}'''
    temp = Path('/etc/vpnmanager/sshd_config.check')
    write(temp, text)
    run('/usr/sbin/sshd', '-t', '-f', str(temp))
    os.replace(temp, '/etc/vpnmanager/sshd_config')
    config['ssh_port'] = number
    config['ssh_bind'] = bind
    save(config)
    run('systemctl', 'enable', '--now', 'vpnmanager-sshd')
    run('systemctl', 'restart', 'vpnmanager-sshd')
    if 'tunnel' in config['enabled']:
        run('systemctl', 'restart', SERVICES['tunnel'])
    if 'squid' in config['enabled']:
        configure('squid', config, config['squid_port'])
    print(f'Dedicated SSH backend listens on {bind}:{number}; administrator SSH is unchanged.')


def squid_config(config):
    networks = [str(ipaddress.ip_network(value, strict=False)) for value in config['squid_networks']]
    if not networks:
        raise ValueError('At least one allowed client IP/CIDR is required.')
    hosts = []
    for value in config.get('squid_hosts', []):
        endpoint(value.lstrip('.'))
        hosts.append(value)
    host_acl = ('acl manager_hosts dstdomain ' + ' '.join(hosts) + '\n'
                + 'acl host_ports port 80 443\n'
                + 'http_access allow manager_clients host_ports manager_hosts\n') if hosts else ''
    proxy_ports = ' '.join(str(entry['port']) for entry in proxy_config.listeners(config)) or str(config['tunnel_port'])
    return f'''http_port {config['squid_port']}
visible_hostname plh-vpn-panel
acl manager_clients src {' '.join(networks)}
acl vpn_backend dst 127.0.0.1/32
acl vpn_ports port {config['ssh_port']} {config['openvpn_port']} {proxy_ports}
http_access allow manager_clients vpn_ports vpn_backend
{host_acl}http_access deny all
cache deny all
forwarded_for delete
via off
'''


def configure(name, config, number):
    number = port(number)
    if name not in SERVICES:
        raise ValueError('Unknown service.')
    old_port = config[name + '_port']
    known_proxy_port = name == 'tunnel' and 'tunnel' in config['enabled'] and number in {entry['port'] for entry in proxy_config.listeners(config)}
    if not known_proxy_port and (name not in config['enabled'] or old_port != number):
        # Distribution packages may already start their default listener.
        if name == 'squid' and number == 3128 and name not in config['enabled']:
            run('systemctl', 'stop', 'squid')
        if name == 'openvpn' and config.get('openvpn_proto') == 'udp':
            free_port(number, 'udp')
        else:
            free_port(number)
    config[name + '_port'] = number
    if name == 'squid':
        print('[1/4] Preparing Squid configuration...', flush=True)
        path = Path('/etc/squid/squid.conf')
        backup(path)
        candidate = path.with_name('vpnmanager-check.conf')
        write(candidate, squid_config(config), 0o644)
        print('[2/4] Checking Squid configuration...', flush=True)
        run('squid', '-k', 'parse', '-f', str(candidate))
        os.replace(candidate, path)
    elif name == 'tls':
        cert = Path('/etc/vpnmanager/tls.pem')
        if not cert.exists():
            run('openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '365',
                '-subj', '/CN=VPN-Manager/O=PLH VPNs Management 2027', '-keyout', '/etc/vpnmanager/tls.key',
                '-out', '/etc/vpnmanager/tls.crt')
            write(cert, Path('/etc/vpnmanager/tls.key').read_text() + Path('/etc/vpnmanager/tls.crt').read_text())
        backend = config.get('tls_backend', 'tunnel')
        if backend not in ('ssh', 'tunnel', 'openvpn'):
            raise ValueError('Choose an SSH, OpenVPN or HTTP/WebSocket TLS backend.')
        if backend == 'ssh' and not Path('/etc/vpnmanager/sshd_config').exists():
            raise ValueError('Configure OpenSSH first.')
        if backend != 'ssh' and backend not in config['enabled']:
            raise ValueError('Enable the selected TLS backend first.')
        target_port = config.get('tls_tunnel_port', config['tunnel_port']) if backend == 'tunnel' else config[backend + '_port']
        write('/etc/vpnmanager/stunnel.conf', f'''foreground = yes
pid =
cert = {cert}
sslVersionMin = TLSv1.2
[https-tunnel]
accept = {config['host']}:{number}
connect = 127.0.0.1:{target_port}
''')
    elif name == 'tunnel':
        enabled = {backend for entry in proxy_config.listeners(config, configured=True) for backend in entry['backends']}
        # Keep the direct configure API compatible with old single-listener callers.
        if not enabled:
            enabled = config.get('proxy_backends', ['ssh', 'openvpn'])
        if not enabled or set(enabled) - {'ssh', 'openvpn'}:
            raise ValueError('Select SSH, OpenVPN or both proxy backends.')
        if 'ssh' in enabled and not Path('/etc/vpnmanager/sshd_config').exists():
            raise ValueError('Configure the SSH proxy backend first.')
        if 'openvpn' in enabled and not Path('/etc/openvpn/server/vpnmanager.conf').exists():
            raise ValueError('Configure the OpenVPN proxy backend first.')
    elif name == 'openvpn':
        setup_openvpn(config)
    save(config)
    if name == 'squid':
        print('[3/4] Starting Squid listener...', flush=True)
    start(name, config)
    if name == 'squid':
        print(f'[4/4] Squid is running on TCP {number}.', flush=True)
    if name in ('tunnel', 'openvpn') and 'squid' in config['enabled']:
        configure('squid', config, config['squid_port'])
    if name == 'tunnel' and 'tls' in config['enabled']:
        configure('tls', config, config['tls_port'])


def configure_proxy(config, number, backends, banner=''):
    number = port(number)
    if not backends or set(backends) - {'ssh', 'openvpn'}:
        raise ValueError('Select SSH, OpenVPN or both proxy backends.')
    existing = proxy_config.listeners(config, configured=True)
    if 'tunnel' not in config['enabled'] or number not in {entry['port'] for entry in existing}:
        free_port(number)
    if 'ssh' in backends:
        if not Path('/etc/vpnmanager/sshd_config').exists():
            configure_ssh(config, 2222, '127.0.0.1')
        run('systemctl', 'enable', '--now', 'vpnmanager-sshd')
    if 'openvpn' in backends:
        configure('openvpn', config, config['openvpn_port'])
    config['proxy_backends'] = list(backends)
    entry = {'port': number, 'backends': list(backends), 'default': config.get('proxy_default_backend', backends[0])}
    clean_banner = proxy_config.sanitize_banner(banner)
    if clean_banner:
        entry['banner'] = clean_banner
    config['proxy_listeners'] = [item for item in existing if item['port'] != number] + [entry]
    configure('tunnel', config, number)
    print('Proxy backends: ' + ', '.join(backends))
    print('Use /ssh for SSH and /openvpn for OpenVPN, or an allowed local CONNECT target.')
    if 'openvpn' in backends:
        print(f'OpenVPN WS/raw HTTP port: {number} (not the Online App port).')
        print(r'OpenVPN payload: GET /openvpn HTTP/1.1\r\nHost: [host]\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
    print('Configured proxy listeners:')
    for item in proxy_config.listeners(config, configured=True):
        print(f'  {proxy_config.label(item)}: {item["port"]}')


def openvpn_version():
    # OpenVPN 2.4 prints a valid version banner but exits with status 1.
    result = subprocess.run(['openvpn', '--version'], capture_output=True, text=True, check=False)
    match = re.search(r'^OpenVPN (\d+)\.(\d+)', result.stdout)
    if result.returncode not in (0, 1) or not match:
        raise ValueError('Cannot determine the installed OpenVPN version.')
    version = tuple(map(int, match.groups()))
    if version < (2, 4):
        raise ValueError('OpenVPN 2.4 or later is required.')
    return version


def openvpn_ciphers(version, shared=False):
    if shared:
        prefix = 'ncp-ciphers' if version < (2, 5) else 'data-ciphers'
        fallback = 'cipher AES-256-CBC' if version < (2, 5) else 'data-ciphers-fallback AES-256-CBC'
        return prefix + ' AES-256-GCM:AES-128-GCM:AES-256-CBC\n' + fallback
    # Ubuntu 20.04 ships OpenVPN 2.4, before data-ciphers was introduced.
    if version < (2, 5):
        return 'ncp-ciphers AES-256-GCM:AES-128-GCM'
    return 'data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305'


def setup_openvpn(config):
    if not Path('/dev/net/tun').exists():
        raise ValueError('The host must provide /dev/net/tun for OpenVPN.')
    version = openvpn_version()
    directory = Path('/etc/openvpn/server')
    directory.mkdir(parents=True, exist_ok=True)
    mode = config.get('openvpn_key_source', 'shared')
    if mode not in ('shared', 'unique'):
        raise ValueError('OpenVPN key source must be shared or unique.')
    shared = mode == 'shared'
    if shared:
        shared_keys.install(sys.modules[__name__], directory)
    else:
        pki = Path('/etc/vpnmanager/pki')
        env = {**os.environ, 'EASYRSA_PKI': str(pki), 'EASYRSA_BATCH': '1',
               'EASYRSA_REQ_CN': 'VPN-Manager-CA', 'EASYRSA_ALGO': 'ec', 'EASYRSA_CURVE': 'prime256v1'}
        if not (pki / 'ca.crt').exists():
            run('/usr/share/easy-rsa/easyrsa', 'init-pki', env=env)
            run('/usr/share/easy-rsa/easyrsa', 'build-ca', 'nopass', env=env)
        if not (pki / 'issued/server.crt').exists():
            run('/usr/share/easy-rsa/easyrsa', 'build-server-full', 'server', 'nopass',
                env={key: value for key, value in env.items() if key != 'EASYRSA_REQ_CN'})
        for source, destination in ((pki / 'ca.crt', directory / 'vpnmanager-ca.crt'),
                                    (pki / 'issued/server.crt', directory / 'vpnmanager-server.crt'),
                                    (pki / 'private/server.key', directory / 'vpnmanager-server.key')):
            shutil.copy2(source, destination)
            destination.chmod(0o600)
        key = directory / 'vpnmanager-tls.key'
        if not key.exists():
            if version < (2, 5):
                run('openvpn', '--genkey', '--secret', str(key))
            else:
                run('openvpn', '--genkey', 'secret', str(key))
            key.chmod(0o600)
    plugins = list(Path('/usr/lib').glob('**/openvpn-plugin-auth-pam.so'))
    if not plugins:
        raise ValueError('Distribution OpenVPN PAM plugin was not found.')
    write('/etc/pam.d/vpnmanager', '''auth requisite pam_succeed_if.so user ingroup vpnmanager
auth required pam_unix.so
account required pam_unix.so
''', 0o644)
    ovpn_proto = config.get('openvpn_proto', 'tcp')
    if ovpn_proto not in ('tcp', 'udp'):
        raise ValueError('OpenVPN protocol must be tcp or udp.')
    exit_notify = 'explicit-exit-notify 1\n' if ovpn_proto == 'udp' else ''
    dns_servers = config.get('openvpn_dns') or ['1.1.1.1', '9.9.9.9']
    for server_ip in dns_servers:
        ipaddress.ip_address(server_ip)
    dns_lines = '\n'.join(f'push "dhcp-option DNS {server_ip}"' for server_ip in dns_servers)
    mtu = config.get('openvpn_mtu')
    mtu_line = f'tun-mtu {int(mtu)}\n' if mtu else ''
    if mtu and not 1200 <= int(mtu) <= 1500:
        raise ValueError('OpenVPN MTU must be between 1200 and 1500.')
    write(directory / 'vpnmanager.conf', f'''port {config['openvpn_port']}
proto {'udp' if ovpn_proto == 'udp' else 'tcp-server'}
dev tun-vpnmanager
topology subnet
server 10.80.0.0 255.255.255.0
ca vpnmanager-ca.crt
cert vpnmanager-server.crt
key vpnmanager-server.key
{'dh vpnmanager-dh.pem' if shared else 'dh none'}
{'tls-auth vpnmanager-tls.key 0' if shared else 'tls-crypt vpnmanager-tls.key'}
auth SHA256
tls-version-min 1.2
{openvpn_ciphers(version, shared)}
verify-client-cert none
username-as-common-name
duplicate-cn
plugin {plugins[0]} vpnmanager
{admission.openvpn_options()}push "redirect-gateway def1 bypass-dhcp"
{dns_lines}
{mtu_line}{login_banner.openvpn_option(login_banner.BANNER.read_text() if login_banner.BANNER.exists() else "")}
{exit_notify}keepalive 10 60
persist-key
persist-tun
user nobody
group nogroup
status /run/openvpn-server/vpnmanager.status 10
status-version 3
management /run/openvpn-server/vpnmanager.mgmt unix
management-client-user root
verb 3
''')
    write('/etc/sysctl.d/90-vpnmanager.conf', 'net.ipv4.ip_forward=1\n', 0o644)
    run('sysctl', '-p', '/etc/sysctl.d/90-vpnmanager.conf')
    # Dedicated chains; never flush the host firewall or disable UFW.
    write('/usr/local/lib/vpnmanager/firewall.sh', '''#!/usr/bin/env bash
set -euo pipefail
iptables -t nat -N VPNMANAGER_NAT 2>/dev/null || true
iptables -t nat -C VPNMANAGER_NAT -s 10.80.0.0/24 ! -d 10.80.0.0/24 -j MASQUERADE 2>/dev/null || iptables -t nat -A VPNMANAGER_NAT -s 10.80.0.0/24 ! -d 10.80.0.0/24 -j MASQUERADE
iptables -t nat -C POSTROUTING -j VPNMANAGER_NAT 2>/dev/null || iptables -t nat -A POSTROUTING -j VPNMANAGER_NAT
iptables -N VPNMANAGER_FWD 2>/dev/null || true
iptables -C VPNMANAGER_FWD -i tun-vpnmanager -s 10.80.0.0/24 -j ACCEPT 2>/dev/null || iptables -A VPNMANAGER_FWD -i tun-vpnmanager -s 10.80.0.0/24 -j ACCEPT
iptables -C VPNMANAGER_FWD -o tun-vpnmanager -d 10.80.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -A VPNMANAGER_FWD -o tun-vpnmanager -d 10.80.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -C FORWARD -j VPNMANAGER_FWD 2>/dev/null || iptables -I FORWARD 1 -j VPNMANAGER_FWD
''', 0o700)
    write('/etc/systemd/system/vpnmanager-firewall.service', '''[Unit]
Description=VPN Manager IPv4 forwarding rules
After=network-pre.target ufw.service
Before=openvpn-server@vpnmanager.service
[Service]
Type=oneshot
ExecStart=/usr/local/lib/vpnmanager/firewall.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
''', 0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', 'vpnmanager-firewall')
    run('systemctl', 'restart', 'vpnmanager-firewall')


def endpoint(value):
    if not value or len(value) > 253 or not re.fullmatch(r'[A-Za-z0-9.:-]+', value):
        raise ValueError('Enter a public IP address or DNS hostname, without a scheme or port.')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        if ':' in value or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label) for label in value.split('.')):
            raise ValueError('Invalid hostname.')
    return value


def detect_public_ip():
    """Detect the routable address, including VPS instances behind provider NAT."""
    for url in ('https://api.ipify.org', 'https://ipv4.icanhazip.com'):
        try:
            with urlopen(url, timeout=2) as response:
                value = response.read(128).decode('ascii').strip()
            if ipaddress.ip_address(value).is_global:
                return value
        except (OSError, URLError, ValueError, UnicodeError):
            continue
    try:
        routes = json.loads(capture('ip', '-j', 'route', 'get', '1.1.1.1'))
        value = routes[0].get('prefsrc', '')
        if ipaddress.ip_address(value).is_global:
            return value
    except (OSError, subprocess.SubprocessError, ValueError, IndexError, KeyError):
        pass
    return ''


def export_client(config, output):
    host = endpoint(config['endpoint'])
    directory = Path('/etc/openvpn/server')
    ca = (directory / 'vpnmanager-ca.crt').read_text()
    key = (directory / 'vpnmanager-tls.key').read_text()
    if ('BEGIN CERTIFICATE' not in ca or 'BEGIN OpenVPN Static key V1' not in key
            or 'PRIVATE KEY' in ca or 'PRIVATE KEY' in key):
        raise ValueError('The client CA/TLS authentication files are invalid or contain an unexpected private key.')
    server_config = (directory / 'vpnmanager.conf').read_text()
    shared = any(row.startswith('tls-auth ') for row in server_config.splitlines())
    server_udp = any(row.strip() == 'proto udp' for row in server_config.splitlines())
    transport = config.get('openvpn_client_transport', 'direct')
    if transport not in ('direct', 'proxy', 'custom-app'):
        raise ValueError('Choose direct, HTTP proxy or a custom-app client transport.')
    if server_udp and transport != 'direct':
        raise ValueError('Proxy/custom-app transport requires OpenVPN TCP mode.')
    proxy_port = proxy_config.port_for(config, 'openvpn') if transport in ('proxy', 'custom-app') else None
    remote = '127.0.0.1' if transport == 'proxy' else host
    remote_port = proxy_port if transport == 'custom-app' else config['openvpn_port']
    proxy = f'http-proxy {host} {proxy_port}\nhttp-proxy-option VERSION 1.1\n' if transport == 'proxy' else ''
    cipher_list = 'AES-256-GCM:AES-128-GCM' + (':AES-256-CBC' if shared else '')
    fallback = 'data-ciphers-fallback AES-256-CBC\ncipher AES-256-CBC\n' if shared else ''
    key_tag = 'tls-auth' if shared else 'tls-crypt'
    direction = 'key-direction 1\n' if shared else ''
    client_proto = 'udp' if server_udp else 'tcp-client'
    write(output, f'''client
dev tun
proto {client_proto}
remote {remote} {remote_port}
{proxy}resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name server name
auth-user-pass
auth-nocache
tls-version-min 1.2
ignore-unknown-option data-ciphers ncp-ciphers data-ciphers-fallback
data-ciphers {cipher_list}
ncp-ciphers {cipher_list}
{fallback}auth SHA256
{direction}verb 3
<ca>
{ca}</ca>
<{key_tag}>
{key}</{key_tag}>
''')
    print(f'Client profile written to {output}. It uses managed account credentials.')
    if transport == 'custom-app':
        print('In HTTP Custom, enable your WS/HTTP payload and use GET /openvpn HTTP/1.1.')
        print('This profile has no http-proxy directive; the app supplies the HTTP handshake.')


def diagnostics(config):
    print('Configured connection ports:')
    for item in proxy_config.listeners(config, configured=True):
        print(f'  {proxy_config.label(item)}: TCP {item["port"]}; default backend: {item["default"]}')
    if 'openvpn' in config['enabled']:
        ovpn_proto = config.get('openvpn_proto', 'tcp').upper()
        print(f'  OpenVPN: {ovpn_proto} {config["openvpn_port"]}')
    if 'tls' in config['enabled']:
        print(f'  SSL: TCP {config["tls_port"]}; backend: {config.get("tls_backend", "tunnel")}')
    print('Service status:')
    for name, unit in {'ssh backend': 'vpnmanager-sshd', **SERVICES, 'watchdog timer': 'vpnmanager-watchdog.timer'}.items():
        result = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True)
        print(f'  {name}: {result.stdout.strip()}')
    disk = shutil.disk_usage('/')
    print(f'\nDisk (/): {disk.used / 1024**3:.1f} GiB used / {disk.total / 1024**3:.1f} GiB total ({disk.free / 1024**3:.1f} GiB free)')
    print('Certificate expiry:')
    for label, cert_path in (('SSL/TLS', Path('/etc/vpnmanager/tls.crt')),
                             ('UDP Leaf', Path('/etc/vpnmanager/udp-server.crt')),
                             ('OpenVPN CA', Path('/etc/openvpn/server/vpnmanager-ca.crt'))):
        if cert_path.exists():
            end = subprocess.run(['openssl', 'x509', '-in', str(cert_path), '-noout', '-enddate'], capture_output=True, text=True).stdout.strip()
            print(f'  {label}: {end or "unknown"}')
    if shutil.which('ufw'):
        ufw_out = subprocess.run(['ufw', 'status'], capture_output=True, text=True).stdout.splitlines()[:1]
        if ufw_out:
            print('UFW: ' + ufw_out[0])
    print('\nTCP/UDP listeners:')
    run('ss', '-lntup')
    import tunnel
    print('\nProxy telemetry:', json.dumps(tunnel.read_stats()))
    print('\nOnline sessions:')
    print(json.dumps(collect(), indent=2))
    print('\nCheck DNS A/AAAA records, TLS certificate, provider firewall and client protocol.')
    print('The server cannot override an ISP blocking its IP address or protocol.')
    print('For full-tunnel clients, test DNS and reduce client tun-mtu to 1400 if large transfers stall.')
    print('Account counts are sessions, not unique people; SSH and OpenVPN may count the same person twice.')


def import_tls_cert(cert_file, key_file, managed_lineage=None):
    cert_path, key_path = Path(cert_file), Path(key_file)
    if not cert_path.is_file() or not key_path.is_file():
        raise ValueError('Certificate or private key file was not found.')
    cert_text = cert_path.read_text()
    key_text = key_path.read_text()
    if 'BEGIN CERTIFICATE' not in cert_text or 'PRIVATE KEY' not in key_text:
        raise ValueError('Provide PEM certificate and private key files.')
    cert_pub = capture('openssl', 'x509', '-in', str(cert_path), '-noout', '-pubkey')
    key_pub = capture('openssl', 'pkey', '-in', str(key_path), '-pubout')
    if cert_pub != key_pub:
        raise ValueError('Certificate and private key do not match.')
    write('/etc/vpnmanager/tls.crt', cert_text, 0o600)
    write('/etc/vpnmanager/tls.key', key_text, 0o600)
    write('/etc/vpnmanager/tls.pem', key_text.rstrip() + '\n' + cert_text.rstrip() + '\n', 0o600)
    config = load()
    if managed_lineage:
        config['tls_certbot_lineage'] = managed_lineage
        save(config)
    elif 'tls_certbot_lineage' in config:
        del config['tls_certbot_lineage']
        save(config)
    if 'tls' in config.get('enabled', []):
        run('systemctl', 'restart', SERVICES['tls'])
    if 'online' in config.get('enabled', []) and config.get('online_tls'):
        run('systemctl', 'restart', SERVICES['online'])


def issue_tls_cert(domain, email):
    import extras

    domain = endpoint(domain).lower()
    if ':' in domain or '.' not in domain or not any(char.isalpha() for char in domain):
        raise ValueError('Enter a public DNS name for the certificate.')
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email) or len(email) > 254:
        raise ValueError('Enter a valid email address.')
    free_port(80)
    if not shutil.which('certbot'):
        extras.package(sys.modules[__name__], 'certbot')
    name = 'plhvpn-' + hashlib.sha256(domain.encode()).hexdigest()[:20]
    run('certbot', 'certonly', '--standalone', '--non-interactive', '--agree-tos',
        '--cert-name', name, '--email', email, '--domains', domain,
        env={**os.environ, 'PLH_CERTBOT_ISSUING': '1'})
    lineage = CERTBOT_LIVE / name
    import_tls_cert(lineage / 'fullchain.pem', lineage / 'privkey.pem', managed_lineage=name)
    CERTBOT_HOOK.parent.mkdir(parents=True, exist_ok=True)
    write(CERTBOT_HOOK, '''#!/bin/sh
[ "${PLH_CERTBOT_ISSUING:-0}" != 1 ] || exit 0
[ -x /usr/local/bin/vpnmanager ] || exit 0
exec /usr/local/bin/vpnmanager tls-renew
''', 0o755)
    return domain


def renew_tls_cert(lineage):
    configured = load().get('tls_certbot_lineage')
    if not configured or not re.fullmatch(r'plhvpn-[0-9a-f]{20}', configured):
        return
    path = CERTBOT_LIVE / configured
    if lineage == str(path):
        import_tls_cert(path / 'fullchain.pem', path / 'privkey.pem', managed_lineage=configured)


def tls_info():
    cert = Path('/etc/vpnmanager/tls.crt')
    if not cert.exists():
        return 'No TLS certificate installed yet.'
    return capture('openssl', 'x509', '-in', str(cert), '-noout', '-subject', '-issuer', '-dates', '-fingerprint', '-sha256')


def clear_terminal():
    if sys.stdout.isatty():
        print('\033[2J\033[H\033[3J', end='', flush=True)


def choose(title, options):
    theme.load_saved_theme()
    color = theme.supports_color()
    while True:
        clear_terminal()
        head, *subtitles = title.splitlines()
        print('\n' + theme.page_box(head, color=color))
        for line in subtitles:
            print(theme.paint('  ' + line, theme.PALETTE['info'], color))
        if subtitles:
            print(theme.paint('-' * 47, theme.PALETTE['divider'], color))
        for key, label, _ in options:
            tag = '00' if key == '0' else key.zfill(2) if key.isdigit() else key
            style_kind = 'danger' if key in ('0', '00') else 'nav' if label.lower().startswith('back') else 'service'
            bracket_c, num_c, label_c = theme.BUTTON_STYLES[style_kind]
            if color:
                prefix = f'{theme.paint("[", bracket_c, True)}{theme.paint(tag, num_c, True)}{theme.paint("]", bracket_c, True)}'
                print(f'  {prefix} {theme.paint(label, label_c, True)}')
            else:
                print(f'  {key}. {label}')
        print(theme.paint('=' * 47, theme.PALETTE['border'], color))
        prompt_text = theme.paint('Select an option: ', theme.PALETTE['prompt'], color)
        selected = input(prompt_text).strip().lstrip('0') or '0'
        for key, label, action in options:
            if selected == key:
                clear_terminal()
                if action is not None:
                    print(theme.page_box(head + ' - ' + label, color=color))
                return action
        print(theme.paint('Invalid option. Choose one of the listed numbers.', theme.PALETTE['err'], color))


def connections():
    from classic import Classic
    Classic(sys.modules[__name__]).connections()


def refresh_web(config):
    for name in ('tunnel', 'online'):
        unit = SERVICES[name]
        result = subprocess.run(['systemctl', 'is-active', '--quiet', unit])
        if result.returncode == 0:
            restart_service(name, config)


def restart_enabled(config):
    if Path('/etc/vpnmanager/sshd_config').exists():
        run('systemctl', 'restart', 'vpnmanager-sshd')
    for name in config['enabled']:
        run('systemctl', 'restart', SERVICES[name])


def menu():
    from classic import Classic
    Classic(sys.modules[__name__]).menu()


_lock_depth = 0


@contextlib.contextmanager
def manager_lock(blocking=False):
    global _lock_depth
    if _lock_depth > 0:
        _lock_depth += 1
        try:
            yield
        finally:
            _lock_depth -= 1
        return
    STATE.mkdir(parents=True, exist_ok=True)
    lock_path = STATE / 'manager.lock'
    with lock_path.open('a') as lock:
        os.chmod(lock_path, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB))
        except BlockingIOError:
            raise ValueError('Another management operation is running. Try again when it finishes.')
        _lock_depth += 1
        try:
            yield
        finally:
            _lock_depth -= 1


def main():
    os.environ['LC_ALL'] = 'C.UTF-8'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='menu',
                        choices=['menu', 'udp-menu', 'worker', 'initialize', 'online', 'diagnostics', 'expire',
                                 'serve-online', 'serve-tunnel', 'serve-udp', 'refresh-udp', 'refresh-banner', 'refresh-web',
                                 'refresh-limiter', 'admit-pam', 'serve-admission', 'restore', 'rebuild',
                                 'enforce-limits', 'serve-bot', 'configure-bot', 'feature', 'auto-setup', 'watchdog',
                                 'worker-status', 'create-user', 'delete-user', 'lock-user', 'unlock-user',
                                 'batch-create', 'export-csv', 'import-csv', 'client-card', 'logs',
                                 'verify', 'export-blueprint', 'top', 'backup-prune', 'backup-local', 'backup-schedule', 'tls-renew'])
    parser.add_argument('name', nargs='?', help='Feature name, bot role, backup path, or service')
    parser.add_argument('--password-file', help='Root-private file containing the backup password')
    parser.add_argument('--endpoint', help='Public IP/domain to use after restore or auto-setup')
    parser.add_argument('--profile', choices=worker.PROFILES, default='full', help='Auto-setup stack profile')
    parser.add_argument('--blueprint', help='JSON blueprint file for auto-setup or export-blueprint')
    parser.add_argument('--sync-ufw', action='store_true')
    parser.add_argument('--ssh-port', type=int, default=2222)
    parser.add_argument('--ws-port', type=int, default=80)
    parser.add_argument('--openvpn-port', type=int, default=1194)
    parser.add_argument('--tls-port', type=int, default=443)
    parser.add_argument('--udp-port', type=int, default=36712)
    parser.add_argument('--online-port', type=int, default=81)
    parser.add_argument('--with-dropbear', action='store_true')
    parser.add_argument('--with-badvpn', action='store_true')
    parser.add_argument('--with-bbr', action='store_true')
    parser.add_argument('--no-limiter', action='store_true')
    parser.add_argument('--enable', action='store_true')
    parser.add_argument('--disable', action='store_true')
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--owner', type=int, help='Telegram numeric owner ID for configure-bot')
    parser.add_argument('--user')
    parser.add_argument('--password')
    parser.add_argument('--days', type=int, default=30)
    parser.add_argument('--limit', type=int, default=1)
    parser.add_argument('--prefix', default='user')
    parser.add_argument('--count', type=int, default=5)
    parser.add_argument('--file')
    parser.add_argument('--keep', type=int, default=5)
    parser.add_argument('--notes')
    parser.add_argument('--link', action='store_true')
    args = parser.parse_args()
    root()
    if args.command in ('menu', 'udp-menu', 'worker', 'feature'):
        clear_terminal()
    config = load()
    me = sys.modules[__name__]
    if args.command == 'admit-pam':
        sys.exit(0 if admission.pam(me) else 1)
    elif args.command == 'serve-admission':
        admission.serve(me)
    elif args.command == 'refresh-limiter':
        admission.refresh(me)
    elif args.command == 'serve-udp':
        sys.exit(udp_runtime.serve(me))
    elif args.command == 'refresh-web':
        with manager_lock(blocking=True):
            refresh_web(load())
    elif args.command == 'refresh-banner':
        if login_banner.BANNER.exists() and login_banner.BANNER.read_text().strip():
            login_banner.apply(me, login_banner.BANNER.read_text().rstrip('\n'))
    elif args.command == 'refresh-udp':
        if config.get('udp_port') and config.get('endpoint'):
            if 'udp' in config['enabled']:
                udp_runtime.configure(me, config, config['udp_port'])
            else:
                config['udp_server_name'] = config['endpoint']
                save(config)
    elif args.command == 'tls-renew':
        with manager_lock(blocking=True):
            renew_tls_cert(os.environ.get('RENEWED_LINEAGE'))
    elif args.command == 'configure-bot':
        from telegram_bot import setup
        with manager_lock(blocking=True):
            setup(me, args.name or 'admin', args.owner)
    elif args.command == 'serve-bot':
        from telegram_bot import serve
        serve(me, args.name)
    elif args.command == 'enforce-limits':
        enforce_limits()
    elif args.command == 'serve-online':
        online_serve(config['host'], config['online_port'])
    elif args.command == 'serve-tunnel':
        asyncio.run(tunnel_serve(config['host'], proxy_config.listeners(config, configured=True), config['ssh_port'], config['openvpn_port']))
    elif args.command == 'online':
        print(json.dumps(collect(), indent=2))
    elif args.command == 'worker-status':
        status = worker.worker_status(me)
        if args.json:
            print(json.dumps(status, indent=2))
        else:
            print(f'{status["app"]} ({status["short_name"]}) - Endpoint: {status["endpoint"] or "(unset)"}')
            for row in status['workers']:
                print(f'  {row["name"]:<14} {row["unit"]:<28} {row["state"]:<10} port={row["port"]}')
    elif args.command == 'logs':
        print(worker.tail_logs(me, args.name))
    elif args.command == 'restore':
        import private_backup
        if not args.name:
            raise ValueError('Provide a backup file path or encrypted backup URL.')
        print('Starting backup restore...', flush=True)
        secret = Path(args.password_file).read_text().rstrip('\r\n') if args.password_file else None
        if args.endpoint:
            address = args.endpoint
        else:
            import progress
            with progress.stage('Detecting current server IP'):
                address = detect_public_ip()
            if sys.stdin.isatty():
                address = input(f'Public IP / DNS after restore [{address or config.get("endpoint", "")}]: ').strip() or address or config.get('endpoint')
        with manager_lock(blocking=True):
            private_backup.restore_source(me, args.name, password=secret, endpoint=address)
    elif args.command == 'rebuild':
        import private_backup
        with manager_lock(blocking=True):
            private_backup.rebuild(me)
    elif args.command == 'auto-setup':
        with manager_lock(blocking=True):
            if args.blueprint:
                worker.deploy_blueprint(me, Path(args.blueprint).read_text(), endpoint_override=args.endpoint)
            else:
                worker.auto_deploy(me, profile=args.profile, endpoint=args.endpoint,
                                   ssh_port=args.ssh_port, ws_port=args.ws_port,
                                   openvpn_port=args.openvpn_port, tls_port=args.tls_port,
                                   udp_port=args.udp_port, online_port=args.online_port,
                                   with_dropbear=args.with_dropbear, with_badvpn=args.with_badvpn,
                                   with_bbr=args.with_bbr, with_limiter=not args.no_limiter)
            if args.sync_ufw:
                worker.sync_firewall(me)
    elif args.command == 'verify':
        checks = worker.verify_stack(me)
        if args.json:
            print(json.dumps(checks, indent=2))
        else:
            worker.print_verify_report(me, checks)
        if not checks or any(not check['ok'] for check in checks):
            sys.exit(1)
    elif args.command == 'export-blueprint':
        payload = worker.export_blueprint(me)
        if args.blueprint:
            write(args.blueprint, payload)
            print('Blueprint saved: ' + args.blueprint)
        else:
            print(payload)
    elif args.command == 'watchdog':
        with manager_lock(blocking=False):
            if args.enable:
                worker.configure_watchdog(me, True)
            elif args.disable:
                worker.configure_watchdog(me, False)
            else:
                result = worker.run_watchdog(me)
                print(json.dumps(result, indent=2))
    elif args.command == 'create-user':
        if not args.user or not args.password:
            raise ValueError('Use --user NAME --password SECRET [--days 30] [--limit 1].')
        with manager_lock(blocking=False):
            create_user(args.user, args.days, secret=args.password, limit=args.limit)
            accounts.update(args.user, created_by='cli', **({'note': args.notes} if args.notes else {}))
    elif args.command == 'delete-user':
        if not args.user:
            raise ValueError('Use --user NAME.')
        with manager_lock(blocking=False):
            managed(args.user)
            disconnect(args.user)
            run('userdel', args.user)
            accounts.remove(args.user)
            print('Removed: ' + args.user)
    elif args.command == 'lock-user':
        if not args.user:
            raise ValueError('Use --user NAME.')
        with manager_lock(blocking=False):
            managed(args.user)
            run('usermod', '-L', args.user)
            disconnect(args.user)
            print('Locked: ' + args.user)
    elif args.command == 'unlock-user':
        if not args.user:
            raise ValueError('Use --user NAME.')
        with manager_lock(blocking=False):
            managed(args.user)
            run('usermod', '-U', args.user)
            print('Unlocked: ' + args.user)
    elif args.command == 'batch-create':
        with manager_lock(blocking=False):
            created = worker.batch_create_users(me, args.prefix, args.count, days=args.days,
                                                limit=args.limit, secret=args.password)
            print(json.dumps(created, indent=2))
    elif args.command == 'export-csv':
        data = worker.export_accounts_csv(me)
        if args.file:
            write(args.file, data)
            print('CSV saved: ' + args.file)
        else:
            print(data, end='')
    elif args.command == 'import-csv':
        if not args.file:
            raise ValueError('Use --file PATH.csv.')
        with manager_lock(blocking=False):
            imported = worker.import_accounts_csv(me, Path(args.file).read_text(), default_days=args.days)
            print('Imported:', ', '.join(imported) or '(none)')
    elif args.command in ('backup-local', 'backup-schedule'):
        import private_backup
        with manager_lock(blocking=True):
            if args.command == 'backup-schedule':
                private_backup.configure_schedule(me, None if args.disable else args.keep)
            else:
                archive = private_backup.create(me)
                removed = private_backup.prune_backups(me, load().get('backup_keep', 5))
                print(f'Created {archive.name}; pruned {removed} old backups.')
    elif args.command == 'backup-prune':
        import private_backup
        with manager_lock(blocking=False):
            removed = private_backup.prune_backups(me, keep=args.keep)
            print(f'Pruned {removed} old backup archive(s).')
    elif args.command == 'top':
        from classic import Classic
        Classic(me).live_top()
    elif args.command == 'client-card':
        if not args.user:
            raise ValueError('Use --user NAME.')
        print(worker.client_card(me, args.user, include_link=args.link))
    else:
        with manager_lock(blocking=False):
            if args.command == 'udp-menu':
                from classic import Classic
                Classic(me).udp_menu()
            elif args.command == 'worker':
                from classic import Classic
                Classic(me).worker_hub()
            elif args.command == 'feature':
                from classic import Classic
                Classic(me).feature(args.name)
            else:
                {'initialize': initialize, 'menu': menu, 'diagnostics': lambda: diagnostics(config), 'expire': expire_portable}[args.command]()


if __name__ == '__main__':
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print('\nClosed.')
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'Error: {error}', file=sys.stderr)
        sys.exit(1)
