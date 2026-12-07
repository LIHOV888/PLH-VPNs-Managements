# PLH VPNs Management 2027 — PLH VPN PANEL

The original **two-page SSHPlus menu and option numbers (00–35)** are preserved alongside the upgraded **PLH VPN PANEL** color theme and **`[36]` PLH All-in-One Worker Hub** (`plhworker`). All source is readable English Python and Bash; there is no encrypted/compiled menu payload. V2Ray/Xray standalone setup remains removed.

Source: [sansoe2022/VPN_Manager](https://github.com/sansoe2022/VPN_Manager).
This project is published as `LIHOV888/PLH-VPNs-Managements`.

Supported baseline: **Ubuntu 20.04+ and Debian 12+**, with systemd and root access.
Compatibility checks cover Ubuntu 20.04/22.04/24.04/26.04 and Debian 12/13.
Future releases still require acceptance testing; no script can guarantee an
unreleased OS or access through every ISP.

## Telegram administrator dashboard

On the installed Ubuntu or Debian VPN server, run:

```bash
sudo vpnmanager configure-bot admin --owner YOUR_TELEGRAM_NUMERIC_ID
```

Paste the token from @BotFather when the installer prompts for it. The token is saved in a root-private file. Open the bot's private chat from the owner account and send `/start`. Updates from groups and other users are ignored.

The dashboard offers live session counts, account controls, VPN listeners, service control, verification, logs, backups and network tools. Server changes need a fresh confirmation. Two read jobs can run alongside one server-changing job, with a bounded queue. Queued jobs and pending confirmations expire if the bot service restarts. Telegram applies the client font and theme, with colored buttons on supported clients.

Daily local backups are opt-in. In the dashboard use **Backups and maintenance → Daily backup schedule** or run `sudo vpnmanager backup-schedule --keep 5`. Stop scheduling with `sudo vpnmanager backup-schedule --disable`. Archives stay on the server in `/var/lib/vpnmanager/backups`. For off-server migration, use the encrypted export in the terminal panel.

To issue a Let's Encrypt certificate, use **VPN workers → Issue Let's Encrypt certificate** in the bot or **10 → 06 → 6** in the terminal. The domain must resolve to the VPN host and TCP port 80 must be free and publicly reachable. The Certbot deploy hook updates the managed stunnel and HTTPS API certificate after successful renewal.

## Install or update

Public one-line installer (after the repository is public):

```bash
curl -fsSL https://raw.githubusercontent.com/LIHOV888/PLH-VPNs-Managements/main/Plus | sudo bash
```

The readable bootstrap clones this repository over HTTPS, runs its installer and
removes only its own temporary checkout. You can also clone and inspect it first:

```bash
sudo apt-get update
sudo apt-get install -y git
git clone https://github.com/LIHOV888/PLH-VPNs-Managements.git
cd PLH-VPNs-Managements
sudo bash install.sh
sudo menu
```

For an existing **Modern** install:

```bash
cd PLH-VPNs-Managements
git pull --ff-only
sudo bash install.sh
sudo menu
```

Use **26** on the More page to restart configured services after updating. Existing
Modern accounts, configuration and keys are retained. See [migration](MIGRATION.md)
for the old SSHPlus installation; its opaque jobs are not executed or overwritten.

`plhvpn`, `plhpanel`, `menu`, `vpnmenu`, and `vpnmanager` open the same PLH VPN PANEL menu (`plhworker` opens Worker Hub `36`).

Run `sudo plhworker top` to open the live monitor directly. Use `sudo vpnmanager verify --json` for scriptable checks. It exits with status 1 when a check fails or no workers are configured. Auto setup and activated restores print the verification report.

Export the worker layout with `sudo vpnmanager export-blueprint --blueprint layout.json`. Apply it on another server with `sudo vpnmanager auto-setup --blueprint layout.json --endpoint vpn.example.com`. Use an encrypted backup to migrate users, credentials, and certificates.

Watchdog recovery is logged locally. Set `watchdog_telegram_alerts` to `true` in `/etc/vpnmanager/config.json` to send incident summaries to a configured admin bot.
`Plus` launches the local installer. `Modulos/menu` and the original module entry
names are plain shell launchers; their complete readable implementation is in
[vpnmanager/classic.py](../vpnmanager/classic.py), with OS operations in
[vpnmanager/manager.py](../vpnmanager/manager.py). No menu is compiled during installation.

## Original menu layout

```text
[01] CREATE USER         [11] SPEED TEST
[02] CREATE TRIAL USER   [12] BANNER
[03] REMOVE USER         [13] TRAFFIC
[04] ONLINE MONITOR      [14] OPTIMIZE
[05] CHANGE EXPIRY       [15] BACKUP
[06] CHANGE LIMIT        [16] VIRTUAL MEMORY
[07] CHANGE PASSWORD     [17] LIMITER
[08] REMOVE EXPIRED      [18] BADVPN PRO
[09] USER REPORT         [19] ONLINE APP
[10] CONNECTION MODE     [20] CHECKUSER
[00] EXIT                [21] VPS INFO
                         [22] MORE >>>

[23] ADD HOST            [30] ROOT PASSWORD
[24] REMOVE HOST         [31] AUTO EXECUTION
[25] REBOOT SYSTEM       [32] UPDATE SCRIPT
[26] RESTART SERVICES    [33] REMOVE SCRIPT
[27] BLOCK TORRENT       [34] RESELLER BOT
[28] TELEGRAM BOT        [35] BACK <<<
[29] TRIAL BOT           [00] EXIT <<<
```

The terminal menu has the red title, system/RAM/CPU information, online/expired/total
counts, colored separators and two columns, sized for a 47-column terminal.
Services and API links show green `ON` or red `OFF`. Port states require both a
live listener and its running manager service; TCP and UDP have separate lists.
The main banner also shows Online, Online App and CheckUser URLs when active.
**22** opens More; **35** returns to the first page; **00** exits the main menu.

Connection mode (**10**) keeps the original order:

```text
[01] OPENSSH
[02] SQUID PROXY
[03] DROPBEAR
[04] OPENVPN
[05] PROXY / WEBSOCKET
[06] SSL TUNNEL
[07] SSLH MULTIPLEX
[08] X-UI PANEL
[09] UDP / HYSTERIA
[00] BACK TO MAIN MENU
```

**10 → 00 returns directly to the main menu. It never exits the program.**
The old standalone V2Ray installer remains removed. At the owner's request, **08** now installs x-ui and **09** configures UDP; entries 01–07 retain their numbers.

## First configuration

1. **10 → 01:** configure a managed OpenSSH listener, normally TCP 2222. Choose
   `0.0.0.0` for direct IPv4 access or `127.0.0.1` for tunnel-only access. The
   administrator's existing SSH listener is preserved; occupied ports are rejected.
2. **10 → 03:** optionally enable Dropbear, normally TCP 109.
3. **10 → 05:** configure the HTTP/WebSocket proxy, normally TCP 80.
4. **10 → 06:** configure TLS, normally TCP 443; select SSH, OpenVPN or the
   HTTP/WebSocket proxy as its backend. Select the proxy for WSS clients.
5. **10 → 04:** configure OpenVPN TCP, normally TCP 1194; use its Export option
   to set the public endpoint and write a private client profile.
6. **10 → 02:** configure Squid and the allowed public client IP/CIDR ranges.
7. **01/02:** create regular/trial accounts; **06** sets limits, and **17** enables
   the combined connection limiter. **19** configures the online API.

Allow the selected TCP ports in the host and hosting provider firewalls. Services
are enabled explicitly; the distribution Squid package can start its default
listener when first installed. The installer never disables UFW or enables root
password SSH login. OpenVPN additionally requires `/dev/net/tun`.

## Feature behavior

- **Accounts:** create/remove, minute-based trials, expiry renewal, passwords,
  online monitor/report, expired-account cleanup, and per-user simultaneous limits.
  PAM rejects expired accounts; the expiry timer also locks and disconnects expired
  or locked sessions every minute. Menu 17 enables atomic admission across OpenSSH, Dropbear, OpenVPN and UDP.
  New OpenSSH connections are checked by a managed-account PAM account hook; OpenVPN
  is checked by its client-connect hook before tunnel establishment; UDP is checked
  during authentication. Dropbear disconnects an excess session immediately after
  its native authentication event. Existing valid sessions stay connected when a
  new connection is refused. A 15-second timer handles lowered limits by removing
  newer excess connections instead of disconnecting every session for the user.
  Forwarding accounts have no interactive shell; use SSH forwarding/no-session mode.
- **Banner/traffic/optimization:** text or HTML SSH/Dropbear banner and OpenVPN ECHO, network byte totals,
  package repair/cache cleanup, optional package upgrades and BBR when the host kernel supports it.
- **Backup:** complete manager/application migration with source, keys, credentials,
  optional service binaries and x-ui data. Menu 15 → 03 publishes an encrypted expiring
  download; 15 → 02 restores from file/URL and activates services. Raw local archives
  remain root-only. See [full migration](MIGRATION.md).
- **Virtual memory:** creates/removes only `/var/lib/vpnmanager/swapfile`, with a
  corresponding fstab entry. Other swap devices/files are preserved.
- **BadVPN Pro:** builds BadVPN UDPGW from the pinned upstream 1.999.130 source
  revision, rather than executing the old bundled ELF. Requires Git, CMake and a C
  compiler, installed when selected. The default listener is loopback TCP 7300.
- **Squid hosts:** 23/24 add/remove destination domains. Client source CIDRs still
  apply. Local VPN backend ports are allowed; added domains use ports 80/443.
  A changing mobile public IP may require an appropriate ISP source range.
- **Torrent filtering:** dedicated port/signature rules, without flushing the
  administrator firewall. Encrypted BitTorrent cannot be reliably identified by
  these signatures. Auto execution, service restart, root password change, update,
  reboot and removal are available under their original numbers.
- **Telegram/trial/reseller bots:** readable English implementations in
  `telegram_bot.py`. Configure a separate BotFather token and numeric owner ID for
  each role. Only private chats are accepted. Trial bots allow one trial per user
  per 24 hours; reseller quotas and account ownership are enforced. Tokens stay in
  root-only files. Use `/help` in the bot for commands. See [bot commands](BOTS.md).

These features reproduce the original menu's functions in source form; they do not
execute or decrypt the original ELF menu/bot installers or download their opaque
payloads. Advanced third-party bot extensions and old private backup/API wire formats
are not claimed to be identical. The supported behavior is described above and in code.

## Proxy, TLS and online APIs

The proxy accepts raw HTTP upgrade/CONNECT streams and framed RFC 6455 WebSockets.
Use `/ssh` for SSH and `/openvpn` for OpenVPN. In both-backend mode, the setup prompt
selects which backend plain `GET /` uses. Backends are fixed local
services; client destination headers cannot select arbitrary internal services.
TLS wraps the backend selected in menu 10 → 06. A unique self-signed certificate
is generated initially. Replace `/etc/vpnmanager/tls.pem` with your domain's verified
certificate chain and key, mode 600, then restart `vpnmanager-tls` for normal public trust.

OpenVPN automatically handles Ubuntu 20.04's 2.4 key-generation/cipher options and
newer versions. Profiles use managed username/password authentication and contain
only the CA and shared tls-auth key, never the server private key. Keep profiles private.
VPN routing/NAT is IPv4; configure client IPv6 containment separately if needed.

Online API (normally TCP 81):

- `/server/online_app` → `{"onlines":"3","limite":"2500"}`
- `/server/online` and `/online` → plain session count
- `/health` → health response
- `/checkuser` → **20 → 02** directly starts the API worker and enables CheckUser,
  without entering the Online menu. HTTP Basic login uses the managed username/password.
  The JSON contains exactly `username`, `connection_limit`, and `expire_date`
  (`YYYY-MM-DD`, trial `YYYY-MM-DD HH:MM`, or `Never`). No password/status/online data
  is returned. Put HTTPS in front before sending credentials over an untrusted network.

Counts include authenticated managed SSH, Dropbear and OpenVPN sessions, excluding
administrators/listeners and stale OpenVPN status files. One person using two protocols
counts twice. Dropbear's supervised authentication events and process start identity
avoid counting unauthenticated/root-owned listeners or reused process IDs. `limite`
retains the legacy display value; per-account enforcement is controlled by menu 17.

## Compatibility and verification

```bash
python3 -m unittest discover -s tests -v
for script in install.sh Plus menu Modulos/*; do bash -n "$script"; done
docker build --build-arg DISTRO=ubuntu:20.04 -f tests/Dockerfile -t vpnmanager-test .
docker run --rm vpnmanager-test
```

See [validation](VALIDATION.md) and the [VPS acceptance checklist](ACCEPTANCE.md).
Container tests exercise real SSH/Dropbear login and forwarding, Squid CONNECT,
TLS/SSLH, online counts, expiry, account backup/restore and OpenVPN config generation.
They substitute systemctl/sysctl; production reboot, routed VPN egress, swap/kernel
firewall capabilities and live Telegram/ISP access still need a VPS/client test.

For a failing ISP, compare the same client/profile on another network and check DNS,
A/AAAA records, certificate verification, provider/host firewalls, allowed Squid source
ranges and listener ports. The default public listeners are IPv4; do not advertise an
AAAA record without an IPv6 listener. No menu/payload can guarantee every ISP permits
an IP address or protocol. Use **21** for diagnostics and `journalctl` for service logs.


## OpenVPN keys, downloads and proxy mode

The default `openvpn_key_source` is `shared`: the exact original key bundle is used
on every VPS and is not regenerated. It uses tls-auth, SHA256 and AES-GCM/CBC
compatibility. Certificates expire in May 2036. This private key is intentionally
public/shared, as requested, so it does not provide server-unique secrecy. To retain
server-unique mode instead, explicitly set `openvpn_key_source` to `unique` before
configuring OpenVPN. Switching key/auth modes requires re-exporting client profiles.

10 → 04 → 04 offers local file or download link and direct TCP, HTTP proxy, or
HTTP Custom / app-payload mode. Choose transport **3** when the app injects the
WS/HTTP payload: it exports the public proxy port without an `http-proxy` directive.
Use the proxy port from **10 → 05**, not the Online App port (normally 81).
For a raw HTTP Custom payload:

```text
GET /openvpn HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]
```

The `[crlf]` markers denote CRLF line breaks; use your app's equivalent if different.
Do not add an extra OpenVPN `http-proxy` handshake when the app already supplies it.
Transport **2** supplies standard HTTP CONNECT itself and needs no injected payload.
Links use the existing web service (normally TCP 81), random tokens and a 1-1440
minute expiry (default 60). They serve only client profiles, with no server private
key or stored user passwords. Open the download port in the host/provider firewall.
10 → 04 → 06 revokes links. An HTTPS reverse proxy can be used by setting
`download_base_url` to its public URL in the private config.

10 → 05 selects SSH, OpenVPN or both (default both). Missing SSH is created on
loopback TCP 2222 without modifying administrator SSH; OpenVPN is configured as TCP.
Each setup adds or edits **one port** without replacing other proxy listeners.
For separate services, configure port **8880 → OpenVPN**, then **2086 → SSH**.
Both listeners run together, and `.ovpn` proxy/app exports select an OpenVPN-capable
port rather than whichever listener was edited last. With multiple OpenVPN-capable
listeners, the export menu lets you choose. Option 4 removes one proxy port;
Disable service stops all proxy listeners. Existing single-port configurations are
read automatically; a port overwritten by an older release must be added again.
For **OpenVPN SSL 443**, set 10 → 06's backend to **OpenVPN**. In a custom app,
enable its outer SSL/TLS wrapper and trust a valid server certificate; use a direct
OVPN profile with the app's SSL port override, without a WS/HTTP payload.
Use `/ssh`, `/openvpn`, or a local HTTP CONNECT target. Legacy `X-Real-Host` headers
are limited to the enabled local SSH/OpenVPN ports. The exported HTTP proxy profile
uses standard CONNECT to the OpenVPN backend, so a raw WebSocket adapter is unnecessary.
Original `X-Real-Host: 0.0.0.0:1194` and `127.0.0.1:1194` payloads are accepted on
arbitrary HTTP paths, including absolute URLs; destinations still map only to the
configured local backend. Carrier paths without a target use the selected default;
explicit `/ssh` and `/openvpn` require that backend to be enabled.
Real framed RFC 6455 WebSockets remain supported.

Legacy app payloads with `CONNECT /` followed by a second `CF-RAY / HTTP/1.1`
header are handled as a single raw tunnel. The second HTTP preface is consumed,
including when split across TCP packets; it is not forwarded into SSH/OpenVPN data.
This behavior is separate from framed RFC 6455 WebSocket mode.

The app's **proxy hostname must resolve to this VPS** for a direct connection.
DNS-only mode still uses the IP stored in its A/AAAA record: check that the actual
proxy hostname points to the VPS, not another origin or a Cloudflare edge address.
An HTTP 521 response indicates an upstream origin failure, not a successful tunnel;
replacing the response text with 200 in the app cannot repair the connection.
Test with the VPS IP and the appropriate proxy port before adding any intermediate proxy.

IP/domain prompts offer the saved endpoint, otherwise the detected public VPS IP;
press Enter to accept it. If external detection is unavailable, enter it manually.
The menu banner names each actual Connection Mode listener, for example:

```text
TCP Ports:
  OpenVPN: 1194
  OpenVPN WebSocket: 8880
  SSH WebSocket: 2086
  OpenVPN SSL: 443
UDP Ports: (none)
```

It excludes
unrelated/ephemeral ports, the Online App port, and private SSH helper listeners.
OpenVPN/proxy setup checks that its TCP listener opened before reporting success;
startup failures include recent service journal messages. Updates restart running
proxy/online workers to load the new source.

The original shared keys stay the same on a new VPS. Accounts/configuration still
need migration via menu 15. Update the public endpoint under 10 → 04 → 05 when its
IP/domain changes; old profiles with an old IP must be edited or exported again.

Online App menu 19 → 04 updates `limite` immediately without a restart. It is the
app's advertised capacity, separate from the per-user limiter in 06/17.

## Branding, passwords and Squid

The title is `PLH VPNs Management 2027` (`PLH VPN PANEL`).
Menu 09 displays the username and saved password alongside expiry/status/online
counts. Passwords set from now on are retained in root-only account metadata;
older hashed passwords cannot be recovered and show `(reset to display)` until reset
using 07. The public online/CheckUser API never exposes these report passwords.
Squid setup/stop/restart prints real operation stages, and allowed client CIDRs
have a displayed saved default. IP/domain prompts offer the current detected VPS
IP first and the saved endpoint if detection is unavailable.

## UDP and x-ui

**10 → 09** integrates Hysteria **v1.3.5**, matching the supplied UDP project.
Its native binary comes from the pinned upstream release with a SHA-256 check;
there is no install-key server/loader, second users database, Redis, or separate
online web server. Create a user once in 01/02 (or a bot): SSH, OpenVPN and UDP
use the same account. Hysteria v1 client auth is `username:password`; choose the
configured UDP port (default 36712), obfuscation (default `svpn`) and current IP/DNS as SNI. Port hopping `10000–65000` redirects to that port, matching the original UDP script; an SVPN server field `[host]:10000-50000` is supported. The app authentication field must resolve to `username:password`. Allow the UDP range in the VPS/provider firewall when using it. Existing UDP listeners in the range are excluded when the service starts. Manager-owned NAT rules are removed when UDP stops; other firewall chains are preserved. Trust the server's
`/etc/vpnmanager/udp-ca.crt` or install a certificate valid for your domain.

The supervised daemon records successful authenticated QUIC connections and
removes them on the server's disconnect event. Abruptly closed clients can remain
counted until the negotiated QUIC idle timeout (commonly 20 seconds, up to 60).
Its total is merged into menu 04, the banner and `/server/online[_app]`.
Old `/udpserver/online[_app]` paths alias that same aggregate on the same web port.
Passwords, locks, deletions and expiry use the shared Unix account data. With menu
17 enabled, UDP admissions and combined limits use the same per-account limit.
Hysteria v1 lacks a per-client disconnect control API: revoking an active UDP
session restarts the UDP daemon, so other valid UDP clients may briefly reconnect.

**10 → 08** auto-detects the OS: sansoe2022/x-ui on Ubuntu 20/22 and Debian;
alireza0/x-ui on Ubuntu 24+. The selected repository is printed before installation. Installer source is pinned/checksummed; upstream release downloads keep
TLS certificate verification enabled. x-ui retains its own panel/inbound settings,
and its installation/database are included in full backups. The old separate
V2Ray menu installer has not been reintroduced.

Menu **11** uses a single-connection HTTPS bandwidth test (roughly 33 MB), showing
HTTPS latency plus download/upload Mbps. If the primary server is unavailable,
it attempts an OVH download-only fallback and labels upload as unavailable.

## Phone layout, installer input and restore progress

User report/monitor entries are aligned cards that fit the 47-column menu rather
than a wide table. Long passwords wrap without truncation. Menu columns reserve
space for colored ON/OFF flags, keeping their visible alignment.

Fresh-install input accepts CRLF, surrounding whitespace and 01/02. Invalid input
repeats the choice; valid choices immediately print the next package/install stage.
Restore shows source/download progress, byte percentages when available, password
verification/decryption, archive application, a safety-snapshot stage and service
activation. Long stages emit elapsed-time heartbeats rather than appearing idle.

UDP restore sets `udp_server_name` to the current IP/domain chosen at restore.
A matching server leaf certificate is issued using the saved CA and existing private
keys. Legacy two-file self-signed UDP setups are migrated without changing their
trusted CA certificate or server key. Updates also refresh an already-restored UDP
setup automatically; clients should use the current SNI shown in 10 → 09 → 03.


## Login banner and clean pages

Menu **12** applies the banner to the distribution SSH listener (including port 22),
managed SSH and Dropbear. It validates SSH configuration before reloading; authentication
and listening ports are retained. OpenVPN sends the same message as a post-authentication
ECHO, which the client application must support displaying. OpenVPN's standard log
redacts ECHO text; its management channel receives the actual message. Changing a banner
restarts an enabled managed OpenVPN server, so existing VPN clients reconnect.
Updates and activated restores reapply a saved nonempty banner.

`menu` and `udpmanager` clear the terminal on startup. Each menu, submenu and selected
action opens a clean page, including terminal scrollback. Status output and errors remain
visible until Enter is pressed. `udpmanager` opens the integrated UDP menu, using the
same accounts and services as **10 → 09**.


## Combined connection limiter (06 / 17)

Set each user's simultaneous connection limit in **06**, then select **17 → 01**
to turn enforcement ON (**17 → 02** turns it OFF). The account's SSH, Dropbear,
OpenVPN and UDP connections share one total. With limit 2, SSH 1 + OpenVPN 1 fills
the account; an additional UDP connection is refused until a slot becomes free.
WebSocket/TLS transport does not add another count to the underlying SSH/OpenVPN
connection. X-ui's separate panel accounts are outside this Unix account limiter.

A root-private file lock makes the capacity check and reservation atomic across
protocols and concurrent login attempts. SSH reservations identify the privileged
connection process, including OpenSSH's temporary PAM helper; process start IDs
prevent PID reuse and exited/zombie processes release their slots. OpenVPN uses
its native client-connect/disconnect hooks via a local root admission service,
which validates the hook's ancestry against the root-owned OpenVPN server PID.
Its existing PAM password/expiry checks remain in use. UDP shares the same ledger
and releases slots when Hysteria reports disconnection. An abruptly closed UDP
client can still occupy its slot until the negotiated QUIC idle timeout.

Updates and restore rebuilds install the hooks automatically. The first migration
of an already configured OpenVPN server to the hooks restarts that managed server;
clients reconnect. Administrator SSH accounts outside the `vpnmanager` group skip
the admission helper at the PAM stack, and managed-account hooks are removed on
uninstall. Toggling the limiter does not restart SSH/UDP or an already migrated
OpenVPN server. If a lowered limit requires ejecting an existing UDP session,
Hysteria v1 requires a UDP daemon restart; other UDP clients briefly reconnect.

## UDP restart reports 241 or the listener starts slowly

A deliberate supervisor/native-child SIGTERM now exits successfully. Previously
Python returned the native child's negative signal code directly; `-15` became
exit status 241, which systemd misleadingly labels `CONFIGURATION_DIRECTORY`.
Unexpected native failures still propagate as errors. UDP listener readiness now
waits up to 45 seconds, with progress every five seconds, rather than the previous
three-second window. A failed/inactive unit aborts immediately, and errors include
only journal entries since the current start attempt.

Update using the public installer again. If the service still cannot open its port,
collect its recent logs and socket state:

```bash
sudo systemctl status vpnmanager-udp --no-pager
sudo journalctl -u vpnmanager-udp --since '-2 minutes' -n 80 --no-pager
sudo ss -H -lun 'sport = :36712'
```

## Pipelined carrier payloads and UDP port-hopping cleanup

The raw HTTP proxy accepts GET/CONNECT/CF-RAY/PATCH/POST/PUT/HEAD/OPTIONS/DELETE
carrier requests. It strips up to four additional HTTP header blocks before native
SSH/OpenVPN bytes, including this absolute-GET followed by PATCH handshake:

```text
GET http://help.twitter.com/ HTTP/1.1[crlf]Host: help.twitter.com[crlf]User-Agent: [ua][crlf][crlf]PATCH / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]
```

Use your VPS SSH WebSocket port (for example 2086) or OpenVPN WebSocket port (8880)
as the actual proxy. Carrier Host/URL fields do not make the server connect to that
website. The selected listener retains its fixed local backend. RFC 6455 requests
with a WebSocket key still use GET and version 13; their frames are not stripped.
Malformed/oversized or excessive header blocks are rejected. Actual carrier/ISP
acceptance is separate from parsing and transporting the payload on this server.

UDP installs `v1.3.5-modern.1`, a reproducible patched Hysteria v1 core. QUIC port
hopping used to change the remote address reported on disconnect, leaving the
original online/admission key behind. The core now uses an address plus unique connection ID as the same stable identity
for both lifecycle callbacks and releases accepted auth if the hello write fails.
Multiple users behind one IP are kept separate. No credential/CA/private key changes
are needed. Existing cores are upgraded atomically and UDP restarts once on update.
See [native patch and build instructions](../native/README.md).

A client sending QUIC CLOSE releases its slot on that event. If an app/network
vanishes without CLOSE, the negotiated idle timeout releases it automatically;
the manager default for new installations is 10 seconds. Live connections with client keepalives are not
expired by a fixed lease. There is no need to toggle the limiter, change limits
or reboot to recover a normal disconnected UDP slot. Menu 10 → 09 → 03 shows the
installed core version and configured timeout. Menu 10 → 09 → 04 changes it.


## Change UDP idle disconnect timeout

Use **10 → 09 → 04** (or option 04 in `udpmanager`). Enter an integer from 4 to
120 seconds. New setups default to **10 seconds**; install/configure also prompts
for this value. An existing saved value such as 15 survives updates until changed.
With UDP ON, applying the value restarts UDP so connected clients reconnect.
With UDP OFF, it saves both files and leaves the service OFF.

The GitHub default is `DEFAULT_IDLE_TIMEOUT` in `vpnmanager/udp_runtime.py`;
the menu is in `vpnmanager/classic.py`. Installed VPS sources are under
`/usr/local/lib/vpnmanager/`. The persistent setting is `udp_idle_timeout` in
`/etc/vpnmanager/config.json`, and the generated core setting is `idle_timeout`
in `/etc/vpnmanager/udp.json`. The menu updates these automatically. To edit the
persistent setting manually, save it and run `sudo vpnmanager refresh-udp` to apply
it to an enabled service. Editing the generated file alone is overwritten by setup.
No native core rebuild is needed: the manager passes the selected value explicitly.
