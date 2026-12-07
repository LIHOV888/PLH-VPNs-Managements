"""All-in-one VPN worker automation, self-healing watchdog, and batch account tools."""
import csv
import datetime as dt
import io
import ipaddress
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time

import accounts
import proxy_config
import theme

WATCHDOG_LOG = Path('/var/lib/vpnmanager/watchdog.log')
WATCHDOG_UNIT = 'vpnmanager-watchdog'
PROFILES = ('fast', 'full')


def log_watchdog(message):
    WATCHDOG_LOG.parent.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().isoformat(sep=' ', timespec='seconds')
    existing = WATCHDOG_LOG.read_text().splitlines()[-199:] if WATCHDOG_LOG.exists() else []
    existing.append(f'{stamp} {message}')
    temp = WATCHDOG_LOG.with_suffix('.new')
    temp.write_text('\n'.join(existing) + '\n')
    temp.chmod(0o600)
    temp.replace(WATCHDOG_LOG)


def expected_units(config):
    units = []
    if Path('/etc/vpnmanager/sshd_config').exists():
        units.append(('ssh-backend', 'vpnmanager-sshd'))
    for name in config.get('enabled', []):
        import manager
        if name in manager.SERVICES:
            units.append((name, manager.SERVICES[name]))
    if config.get('limiter_enabled'):
        units.append(('admission', 'vpnmanager-admission'))
    return units


def worker_status(m):
    config = m.load()
    try:
        ss_output = m.capture('ss', '-H', '-lntu')
    except (OSError, subprocess.SubprocessError):
        ss_output = ''
    from classic import listening_ports
    ports = listening_ports(ss_output)
    rows = []
    for name, unit in expected_units(config):
        state = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True).stdout.strip() or 'unknown'
        port_num = None
        listening = None
        if name == 'ssh-backend':
            port_num = config.get('ssh_port')
            listening = port_num in ports['tcp']
        elif name == 'tunnel':
            listeners = proxy_config.listeners(config, configured=True)
            port_num = ','.join(str(entry['port']) for entry in listeners) if listeners else config.get('tunnel_port')
            listening = all(entry['port'] in ports['tcp'] for entry in listeners) if listeners else False
        elif name == 'udp' or (name == 'openvpn' and config.get('openvpn_proto') == 'udp'):
            port_num = config.get(f'{name}_port')
            listening = port_num in ports['udp']
        elif f'{name}_port' in config:
            port_num = config[f'{name}_port']
            listening = port_num in ports['tcp']
        rows.append({'name': name, 'unit': unit, 'active': state == 'active', 'state': state,
                     'port': port_num, 'listening': listening})
    watchdog_on = subprocess.run(['systemctl', 'is-active', '--quiet', WATCHDOG_UNIT + '.timer'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    return {'app': theme.APP_NAME, 'short_name': theme.SHORT_NAME, 'endpoint': config.get('endpoint', ''),
            'limiter_enabled': bool(config.get('limiter_enabled')), 'watchdog_enabled': watchdog_on,
            'workers': rows}


def configure_watchdog(m, enabled):
    m.write(f'/etc/systemd/system/{WATCHDOG_UNIT}.service', '''[Unit]
Description=PLH VPN PANEL self-healing worker watchdog
[Service]
Type=oneshot
ExecStart=/usr/local/bin/vpnmanager watchdog --run
''', 0o644)
    m.write(f'/etc/systemd/system/{WATCHDOG_UNIT}.timer', '''[Unit]
Description=Check PLH VPN PANEL workers every 2 minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
[Install]
WantedBy=timers.target
''', 0o644)
    m.run('systemctl', 'daemon-reload')
    m.run('systemctl', 'enable' if enabled else 'disable', '--now', f'{WATCHDOG_UNIT}.timer')
    log_watchdog(f'Watchdog {"enabled" if enabled else "disabled"}')
    print('Auto-Heal Watchdog ' + ('ON (checks every 2 minutes).' if enabled else 'OFF.'))


def run_watchdog(m):
    config = m.load()
    restarted = []
    failed = []
    paused = set(config.get('watchdog_paused_units', []))
    units = [(name, unit) for name, unit in expected_units(config) if unit not in paused]
    for name, unit in units:
        result = subprocess.run(['systemctl', 'is-active', '--quiet', unit])
        if result.returncode != 0:
            try:
                m.run('systemctl', 'restart', unit)
                restarted.append(unit)
                log_watchdog(f'Recovered {name} ({unit})')
            except (OSError, subprocess.SubprocessError) as error:
                failed.append((unit, str(error)))
                log_watchdog(f'Recovery failed for {name} ({unit}): {error}')
    if (restarted or failed) and config.get('watchdog_telegram_alerts', False):
        import telegram_bot
        summary = [f'{theme.SHORT_NAME} Watchdog Alert:']
        if restarted:
            summary.append('Recovered: ' + ', '.join(restarted))
        if failed:
            summary.append('Failed: ' + ', '.join(f'{u} ({e})' for u, e in failed))
        telegram_bot.notify_owner('\n'.join(summary))
    return {'checked': len(units), 'restarted': restarted, 'failed': failed}


def tail_logs(m, unit_or_name=None, lines=40):
    config = m.load()
    if unit_or_name:
        unit = m.SERVICES.get(unit_or_name, unit_or_name)
        if unit_or_name == 'ssh':
            unit = 'vpnmanager-sshd'
        elif unit_or_name == 'admission':
            unit = 'vpnmanager-admission'
        elif unit_or_name == 'watchdog':
            unit = WATCHDOG_UNIT
        output = m.capture('journalctl', '-u', unit, '-n', str(lines), '--no-pager', '-o', 'short-iso')
        return output or f'(no journal entries for {unit})'
    sections = []
    for name, unit in expected_units(config):
        out = subprocess.run(['journalctl', '-u', unit, '-n', '10', '--no-pager', '-o', 'cat'],
                             capture_output=True, text=True).stdout.strip()
        sections.append(f'--- {name} ({unit}) ---\n{out or "(empty)"}')
    return '\n'.join(sections) if sections else '(no active workers configured)'


def port_available(m, number, protocol='tcp'):
    flag = '-lun' if protocol == 'udp' else '-ltn'
    return not bool(m.capture('ss', '-H', flag, 'sport', '=', str(number)))


def auto_deploy(m, profile='full', endpoint=None, ssh_port=2222, ssh_bind='0.0.0.0',
                openvpn_port=1194, ws_port=80, openvpn_ws_port=8880, ssh_ws_port=2086,
                tls_port=443, udp_port=36712, online_port=81, with_dropbear=False,
                dropbear_port=109, with_badvpn=False, badvpn_port=7300,
                with_limiter=True, with_checkuser=True, with_watchdog=True,
                with_bbr=False, banner_text=None, settings=None, listeners=None,
                tls_backend=None):
    """Idempotent one-shot VPN worker stack deployment with conflict validation."""
    if profile not in PROFILES:
        raise ValueError('Choose auto-setup profile: fast or full.')
    import extras
    import login_banner
    import udp_runtime

    config = m.load()
    config.update(settings or {})
    config['endpoint'] = m.endpoint(endpoint or config.get('endpoint') or m.detect_public_ip() or '')
    proto = config.get('openvpn_proto', 'tcp')
    if proto not in ('tcp', 'udp'):
        raise ValueError('OpenVPN protocol must be tcp or udp.')
    dns = config.get('openvpn_dns')
    if dns is not None:
        if not isinstance(dns, list):
            raise ValueError('OpenVPN DNS must be a list of IP addresses.')
        config['openvpn_dns'] = [str(ipaddress.ip_address(server)) for server in dns]
    mtu = config.get('openvpn_mtu')
    if mtu is not None and (type(mtu) is not int or not 1200 <= mtu <= 1500):
        raise ValueError('OpenVPN MTU must be between 1200 and 1500.')
    if 'udp_idle_timeout' in config:
        udp_runtime.idle_timeout(config['udp_idle_timeout'])
    for key in ('udp_up_mbps', 'udp_down_mbps'):
        if key in config and (type(config[key]) is not int or config[key] < 1):
            raise ValueError('UDP bandwidth must be a positive integer.')
    if 'udp_port_range' in config:
        parts = str(config['udp_port_range']).split('-')
        if len(parts) != 2 or not all(part.isdecimal() for part in parts) or not 1 <= int(parts[0]) <= int(parts[1]) <= 65535:
            raise ValueError('Invalid UDP hopping range.')
    if listeners is None:
        if profile == 'full' and proto == 'tcp':
            listeners = [{'port': openvpn_ws_port, 'backends': ['openvpn']},
                         {'port': ssh_ws_port, 'backends': ['ssh']}]
        else:
            listeners = [{'port': ws_port, 'backends': ['ssh']}]
    try:
        listeners = proxy_config.listeners({'proxy_listeners': listeners}, configured=True)
    except (KeyError, TypeError) as error:
        raise ValueError('Invalid proxy listener configuration.') from error
    if not listeners:
        raise ValueError('Auto-setup requires a proxy listener.')
    tcp_openvpn = profile == 'full' and proto == 'tcp'
    if not tcp_openvpn and any('openvpn' in entry['backends'] for entry in listeners):
        raise ValueError('OpenVPN WebSocket requires the full profile with TCP OpenVPN.')
    backend = tls_backend or ('openvpn' if tcp_openvpn else 'tunnel')
    if backend not in ('ssh', 'tunnel', 'openvpn') or (backend == 'openvpn' and not tcp_openvpn):
        raise ValueError('Invalid TLS backend for this deployment.')
    if backend == 'tunnel':
        target = m.port((settings or {}).get('tls_tunnel_port') or listeners[-1]['port'])
        if target not in {entry['port'] for entry in listeners}:
            raise ValueError('TLS tunnel target must match a configured proxy listener.')
        config['tls_tunnel_port'] = target

    # Pre-check requested ports that are not already owned by enabled services.
    planned = [('ssh', m.port(ssh_port), 'tcp'), ('online', m.port(online_port), 'tcp'),
               ('tls', m.port(tls_port), 'tcp'), ('udp', m.port(udp_port), 'udp')]
    if profile == 'full':
        planned.append(('openvpn', m.port(openvpn_port), proto))
    planned.extend(('tunnel', entry['port'], 'tcp') for entry in listeners)
    if with_dropbear:
        planned.append(('dropbear', m.port(dropbear_port), 'tcp'))
    if with_badvpn:
        planned.append(('badvpn', m.port(badvpn_port), 'tcp'))

    seen_tcp, seen_udp = set(), set()
    for role, num, protocol in planned:
        bucket = seen_udp if protocol == 'udp' else seen_tcp
        if num in bucket:
            raise ValueError(f'Port conflict in auto-setup plan: {protocol.upper()} {num} assigned twice ({role}).')
        bucket.add(num)

    ipaddress.ip_address(ssh_bind)
    old_ports = {entry['port'] for entry in proxy_config.listeners(config)}
    for role, number, protocol in planned:
        managed = (
            (role == 'tunnel' and number in old_ports)
            or (role == 'ssh' and number == config.get('ssh_port')
                and ssh_bind == config.get('ssh_bind') and Path('/etc/vpnmanager/sshd_config').exists())
            or (role in config['enabled'] and number == config.get(role + '_port'))
        )
        if not managed:
            m.free_port(number, protocol)

    steps = []
    print(f'[1/6] Configuring managed OpenSSH ({ssh_bind}:{ssh_port})...', flush=True)
    m.configure_ssh(config, ssh_port, ssh_bind)
    steps.append(f'OpenSSH {ssh_bind}:{ssh_port}')

    print('[2/6] Configuring OpenVPN and proxy listeners...', flush=True)
    if profile == 'full':
        m.configure('openvpn', config, openvpn_port)
        steps.append(f'OpenVPN {proto.upper()} {openvpn_port}')
    config['proxy_listeners'] = listeners
    config['tls_backend'] = backend
    m.configure('tunnel', config, listeners[-1]['port'])
    steps.extend(f'WebSocket {entry["port"]}' for entry in listeners)

    print(f'[3/6] Configuring SSL/TLS Tunnel ({tls_port})...', flush=True)
    m.configure('tls', config, tls_port)
    steps.append(f'TLS {tls_port}')

    print(f'[4/6] Configuring Hysteria UDP ({udp_port})...', flush=True)
    udp_runtime.configure(m, config, udp_port)
    steps.append(f'UDP {udp_port}')

    if with_dropbear:
        print(f'  Configuring Dropbear ({dropbear_port})...', flush=True)
        extras.dropbear(m, config, dropbear_port)
        steps.append(f'Dropbear {dropbear_port}')
    if with_badvpn:
        print(f'  Configuring BadVPN UDPGW (127.0.0.1:{badvpn_port})...', flush=True)
        extras.badvpn(m, config, badvpn_port)
        steps.append(f'BadVPN {badvpn_port}')

    print(f'[5/6] Configuring Online App & CheckUser API ({online_port})...', flush=True)
    m.configure('online', config, online_port)
    config['checkuser'] = with_checkuser
    m.save(config)
    if with_checkuser:
        steps.append(f'CheckUser {online_port}')

    print('[6/6] Enabling connection limiter, watchdog & banner...', flush=True)
    if with_limiter:
        extras.limiter(m, True)
        steps.append('Limiter ON')
    if with_watchdog:
        configure_watchdog(m, True)
        steps.append('Watchdog ON')
    if with_bbr:
        if not shutil.which('modprobe'):
            extras.package(m, 'kmod')
        m.run('modprobe', 'tcp_bbr')
        m.write('/etc/sysctl.d/91-vpnmanager-bbr.conf',
                'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n', 0o644)
        m.run('sysctl', '-p', '/etc/sysctl.d/91-vpnmanager-bbr.conf')
        steps.append('BBR ON')
    if banner_text:
        login_banner.apply(m, banner_text)
        steps.append('Banner')

    log_watchdog(f'Auto-deploy ({profile}) complete: ' + ', '.join(steps))
    print('PLH All-in-One setup complete: ' + ', '.join(steps))
    print_verify_report(m)
    return steps


def batch_create_users(m, prefix, count, days=30, limit=1, secret=None):
    if not 1 <= count <= 100:
        raise ValueError('Batch count must be between 1 and 100.')
    prefix = prefix.strip().lower()
    m.valid_user(prefix + '1')
    created = []
    existing = set(m.users())
    index = 1
    while len(created) < count:
        candidate = f'{prefix}{index}'
        index += 1
        if candidate in existing:
            continue
        m.valid_user(candidate)
        password = m.validate_password(secret) if secret else secrets.token_urlsafe(9)
        m.create_user(candidate, days, secret=password, limit=limit)
        accounts.update(candidate, created_by='batch')
        created.append({'username': candidate, 'password': password, 'days': days, 'limit': limit})
        existing.add(candidate)
    return created


def export_accounts_csv(m):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['username', 'password', 'limit', 'expiry', 'trial'])
    records = accounts.load()
    for username in sorted(m.users()):
        fields = m.capture('getent', 'shadow', username).split(':')
        record = records.get(username, {})
        if record.get('expires_at'):
            expiry = dt.datetime.fromtimestamp(record['expires_at']).strftime('%Y-%m-%d %H:%M')
        elif fields[7]:
            expiry = (dt.date(1970, 1, 1) + dt.timedelta(days=int(fields[7]))).isoformat()
        else:
            expiry = 'Never'
        writer.writerow([username, record.get('password', ''), record.get('limit', 1), expiry, bool(record.get('trial'))])
    return output.getvalue()


def import_accounts_csv(m, text, default_days=30):
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or 'username' not in reader.fieldnames or 'password' not in reader.fieldnames:
        raise ValueError('CSV must include username,password columns.')
    existing = set(m.users())
    imported = []
    for row in reader:
        name = (row.get('username') or '').strip()
        secret = row.get('password') or ''
        if not name or name in existing:
            continue
        raw_days = (row.get('days') or '').strip()
        if raw_days:
            days = int(raw_days)
        else:
            raw_expiry = (row.get('expiry') or '').strip()
            if raw_expiry and raw_expiry != 'Never':
                try:
                    delta = (dt.date.fromisoformat(raw_expiry[:10]) - dt.date.today()).days
                    days = max(1, delta)
                except ValueError:
                    days = default_days
            else:
                days = default_days
        limit = int(row.get('limit') or 1)
        if not 1 <= limit <= 1000:
            raise ValueError(f'Invalid limit for {name}: must be 1-1000.')
        m.create_user(name, days, secret=secret, limit=limit)
        imported.append(name)
        existing.add(name)
    return imported


def client_card(m, username, include_link=False):
    m.managed(username)
    config = m.load()
    fields = m.capture('getent', 'shadow', username).split(':')
    record = accounts.load().get(username, {})
    if record.get('expires_at'):
        expiry = dt.datetime.fromtimestamp(record['expires_at']).strftime('%Y-%m-%d %H:%M')
    elif fields[7]:
        expiry = (dt.date(1970, 1, 1) + dt.timedelta(days=int(fields[7]))).isoformat()
    else:
        expiry = 'Never'
    host = config.get('endpoint') or '(set endpoint)'
    lines = [
        f'=== {theme.APP_NAME} ({theme.SHORT_NAME}) ===',
        f'Host / IP       : {host}',
        f'Username        : {username}',
        f'Password        : {record.get("password", "(reset with menu 07 to display)")}',
        f'Conn Limit      : {record.get("limit", 1)}',
        f'Expires         : {expiry}',
    ]
    for key, label in (('note', 'Note'), ('created_by', 'Created by')):
        if record.get(key):
            lines.append(f'{label:<16}: {record[key]}')
    enabled = set(config.get('enabled', []))
    if config.get('ssh_bind') not in (None, '127.0.0.1', '::1'):
        lines.append(f'OpenSSH Direct  : {config.get("ssh_port")}')
    if 'dropbear' in enabled:
        lines.append(f'Dropbear SSH    : {config.get("dropbear_port")}')
    for entry in proxy_config.listeners(config):
        lines.append(f'{proxy_config.label(entry):<16}: {entry["port"]}')
    if 'openvpn' in enabled:
        protocol = config.get('openvpn_proto', 'tcp').upper()
        lines.append(f'OpenVPN {protocol}     : {config.get("openvpn_port")}')
    if 'tls' in enabled:
        lines.append(f'SSL / TLS ({config.get("tls_backend", "tunnel")}): {config.get("tls_port")}')
    if 'udp' in enabled:
        lines.append(f'Hysteria UDP    : {config.get("udp_port")} (obfs: {config.get("udp_obfs", "svpn")}, hop: {config.get("udp_port_range", "10000-65000")}, auth: {username}:<password>)')
    if 'online' in enabled:
        lines.append(f'Online App API  : http://{host}:{config.get("online_port")}/server/online_app')
        if config.get('checkuser'):
            lines.append(f'CheckUser API   : http://{host}:{config.get("online_port")}/checkuser')
    if include_link and 'openvpn' in enabled and config.get('endpoint'):
        import profile_links
        link, _ = profile_links.create(m, config, 60)
        lines.append(f'OVPN Profile URL: {link}')
    lines.append('WS Payload      : GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]')
    return '\n'.join(lines)


def verify_stack(m):
    """Run non-destructive health and listener self-checks on all configured workers."""
    import admission
    import ssl
    from urllib.request import urlopen
    config = m.load()
    info = worker_status(m)
    checks = []
    for row in info['workers']:
        ok = row['active'] and (row['listening'] is not False)
        detail = f'unit={row["state"]}, port={row["port"]}, listening={row["listening"]}'
        checks.append({'name': row['name'], 'ok': ok, 'detail': detail})
    for row in info['workers']:
        name = row['name']
        if name not in ('ssh-backend', 'tunnel', 'openvpn', 'tls') or not row['listening']:
            continue
        if name == 'openvpn' and config.get('openvpn_proto') == 'udp':
            continue
        address = config.get('ssh_bind') if name == 'ssh-backend' else config.get('host')
        address = {'0.0.0.0': '127.0.0.1', '::': '::1'}.get(address, address or '127.0.0.1')
        for number in str(row['port']).split(','):
            try:
                with socket.create_connection((address, int(number)), timeout=3) as connection:
                    if name == 'tls':
                        with ssl._create_unverified_context().wrap_socket(connection):
                            pass
                checks.append({'name': name + '-connect', 'ok': True, 'detail': number})
            except OSError as error:
                checks.append({'name': name + '-connect', 'ok': False, 'detail': f'{number}: {error}'})
    if config.get('limiter_enabled'):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(3)
                client.connect(str(admission.SOCKET))
            sock_ok = True
        except OSError:
            sock_ok = False
        checks.append({'name': 'admission-socket', 'ok': sock_ok, 'detail': str(admission.SOCKET)})
    if 'online' in config.get('enabled', []):
        port = config.get('online_port', 81)
        scheme = 'https' if config.get('online_tls') and Path('/etc/vpnmanager/tls.pem').exists() else 'http'
        ctx = ssl._create_unverified_context() if scheme == 'https' else None
        try:
            with urlopen(f'{scheme}://127.0.0.1:{port}/health', timeout=3, context=ctx) as resp:
                ok = resp.status == 200
                detail = f'{scheme}://127.0.0.1:{port}/health -> {resp.status}'
        except (OSError, ValueError) as error:
            ok = False
            detail = str(error)
        checks.append({'name': 'online-health', 'ok': ok, 'detail': detail})
    return checks


def print_verify_report(m, checks=None):
    checks = verify_stack(m) if checks is None else checks
    color = theme.supports_color()
    print(theme.page_box('PLH STACK VERIFICATION', color=color))
    if not checks:
        print('No configured workers to verify yet.')
        return checks
    for row in checks:
        tag = theme.paint('PASS', theme.PALETTE['ok'], color) if row['ok'] else theme.paint('FAIL', theme.PALETTE['err'], color)
        print(f'  [{tag}] {row["name"]:<16} {row["detail"]}')
    return checks


def sync_firewall(m):
    """Safely open configured PLH VPN PANEL ports in UFW if UFW is active."""
    if not shutil.which('ufw'):
        raise ValueError('UFW is not installed on this host.')
    status = m.capture('ufw', 'status')
    if 'Status: active' not in status:
        print('UFW is inactive; no UFW rules changed.')
        return []
    config = m.load()
    enabled = set(config.get('enabled', []))
    rules = [('22', 'tcp')]
    if config.get('ssh_bind') not in (None, '127.0.0.1', '::1') and Path('/etc/vpnmanager/sshd_config').exists():
        rules.append((str(config['ssh_port']), 'tcp'))
    if config.get('host') not in ('127.0.0.1', '::1'):
        for entry in proxy_config.listeners(config):
            rules.append((str(entry['port']), 'tcp'))
    for name in ('tls', 'dropbear', 'sslh', 'squid', 'online', 'xui'):
        if name in enabled and config.get(name + '_port'):
            rules.append((str(config[name + '_port']), 'tcp'))
    if 'openvpn' in enabled and config.get('openvpn_port'):
        rules.append((str(config['openvpn_port']), config.get('openvpn_proto', 'tcp')))
    if 'udp' in enabled and config.get('udp_port'):
        rules.append((str(config['udp_port']), 'udp'))
        hop = config.get('udp_port_range', '10000-65000').replace('-', ':')
        rules.append((hop, 'udp'))
    applied = []
    for target, proto in dict.fromkeys(rules):
        m.run('ufw', 'allow', f'{target}/{proto}')
        applied.append(f'{target}/{proto}')
    print('UFW synced for: ' + ', '.join(applied))
    return applied


def export_blueprint(m):
    config = m.load()
    enabled = set(config.get('enabled', []))
    blueprint = {
        'schema': 1,
        'app': theme.APP_NAME,
        'profile': 'full' if 'openvpn' in enabled else 'fast',
        'endpoint': config.get('endpoint', ''),
        'ssh_port': config.get('ssh_port', 2222),
        'ssh_bind': config.get('ssh_bind', '0.0.0.0'),
        'openvpn_port': config.get('openvpn_port', 1194),
        'openvpn_proto': config.get('openvpn_proto', 'tcp'),
        'openvpn_dns': config.get('openvpn_dns', ['1.1.1.1', '9.9.9.9']),
        'openvpn_mtu': config.get('openvpn_mtu'),
        'proxy_listeners': proxy_config.listeners(config, configured=True),
        'tls_port': config.get('tls_port', 443),
        'tls_backend': config.get('tls_backend', 'tunnel'),
        'tls_tunnel_port': config.get('tls_tunnel_port', config.get('tunnel_port', 80)),
        'udp_port': config.get('udp_port', 36712),
        'udp_idle_timeout': config.get('udp_idle_timeout', 10),
        'udp_port_range': config.get('udp_port_range', '10000-65000'),
        'udp_up_mbps': config.get('udp_up_mbps', 100),
        'udp_down_mbps': config.get('udp_down_mbps', 100),
        'online_port': config.get('online_port', 81),
        'checkuser': bool(config.get('checkuser', False)),
        'online_tls': bool(config.get('online_tls', False)),
        'with_dropbear': 'dropbear' in enabled,
        'dropbear_port': config.get('dropbear_port', 109),
        'with_badvpn': 'badvpn' in enabled,
        'badvpn_port': config.get('badvpn_port', 7300),
        'with_limiter': bool(config.get('limiter_enabled', False)),
        'with_watchdog': worker_status(m)['watchdog_enabled'],
        'with_bbr': Path('/etc/sysctl.d/91-vpnmanager-bbr.conf').exists(),
        'ui_theme': config.get('ui_theme', 'ocean'),
        'trial_autopurge_hours': config.get('trial_autopurge_hours', 0),
    }
    return json.dumps(blueprint, indent=2) + '\n'


def deploy_blueprint(m, raw_json, endpoint_override=None):
    data = json.loads(raw_json)
    if not isinstance(data, dict) or data.get('schema') != 1:
        raise ValueError('Invalid PLH VPN blueprint JSON.')
    fields = ('openvpn_proto', 'openvpn_dns', 'openvpn_mtu', 'tls_tunnel_port',
              'udp_idle_timeout', 'udp_port_range', 'udp_up_mbps', 'udp_down_mbps',
              'online_tls', 'ui_theme', 'trial_autopurge_hours')
    settings = {key: data[key] for key in fields if key in data}
    listeners = data.get('proxy_listeners')
    if listeners is not None and (not isinstance(listeners, list) or
                                  any(not isinstance(entry, dict) for entry in listeners)):
        raise ValueError('Invalid blueprint proxy listeners.')
    steps = auto_deploy(
        m,
        profile=data.get('profile', 'full'),
        endpoint=endpoint_override or data.get('endpoint') or None,
        ssh_port=data.get('ssh_port', 2222),
        ssh_bind=data.get('ssh_bind', '0.0.0.0'),
        openvpn_port=data.get('openvpn_port', 1194),
        settings=settings,
        listeners=listeners,
        tls_backend=data.get('tls_backend'),
        tls_port=data.get('tls_port', 443),
        udp_port=data.get('udp_port', 36712),
        online_port=data.get('online_port', 81),
        with_dropbear=bool(data.get('with_dropbear', False)),
        dropbear_port=data.get('dropbear_port', 109),
        with_badvpn=bool(data.get('with_badvpn', False)),
        badvpn_port=data.get('badvpn_port', 7300),
        with_limiter=bool(data.get('with_limiter', True)),
        with_checkuser=bool(data.get('checkuser', True)),
        with_watchdog=bool(data.get('with_watchdog', True)),
        with_bbr=bool(data.get('with_bbr', False)),
    )
    if data.get('ui_theme') in theme.THEMES:
        theme.set_theme(data['ui_theme'])
    return steps
