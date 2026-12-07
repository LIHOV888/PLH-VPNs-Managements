# PLH VPNs Management 2027 (PLH VPN PANEL)

## Description

**PLH VPNs Management 2027** (**PLH VPN PANEL**) is an upgraded, readable all-in-one English VPN management panel and automated worker suite for SSH, Dropbear, OpenVPN, WebSocket/SSL, Squid, BadVPN, Hysteria UDP, and x-ui.

## Required

- Ubuntu 20.04+ or Debian 12+, root access and systemd.

## Install / Update

Standard interactive install:
```bash
curl -fsSL https://raw.githubusercontent.com/LIHOV888/PLH-VPNs-Managements/main/Plus | sudo bash
```

One-step all-in-one auto-setup (installs + configures full worker stack):
```bash
sudo bash install.sh --auto --profile full
```

## After install completed
Run: `sudo plhvpn`, `sudo plhpanel`, `sudo menu`, or `sudo vpnmanager`
Open Worker Hub directly: `sudo plhworker` (or select **`36`** in the panel)

## Telegram admin dashboard

Run `sudo vpnmanager configure-bot admin --owner YOUR_TELEGRAM_NUMERIC_ID` on the VPN server and paste the BotFather token at the hidden prompt. Send `/start` in the bot's private chat. The dashboard provides live sessions, account and service management, worker verification, logs, diagnostics and backup controls. See the [administrator setup guide](docs/GUIDE.md#telegram-administrator-dashboard).

## Features

- **Upgraded Color GUI:** Semantic 47-column pill buttons, live RAM/CPU meter bars, and styled submenus (`NO_COLOR` compatible).
- **Protocols:** OpenSSH, Dropbear, OpenVPN, multi-port WebSocket/SSL, SSLH, BadVPN UDPGW, Squid proxy, and Hysteria UDP with port hopping & adjustable idle timeout.
- **All-in-One Worker Hub (`36`):**
  - One-click **Auto All-in-One Stack Deploy** (`full` or `fast` profile) with port conflict validation.
  - **Self-Healing Worker Watchdog** (`vpnmanager-watchdog.timer`, checks every 2 min and auto-restarts failed workers).
  - **Live Worker Health & Logs (`journalctl`)** inside the panel or via CLI (`vpnmanager worker-status --json`, `vpnmanager logs`).
  - **Client Connection Card** (all active ports, payloads, UDP SNI/auth, API links, optional `.ovpn` link).
  - **Batch User Generator** (1–100 accounts) & **CSV Export / Import**.
- **Account & API Suite:** Shared SSH/OpenVPN/UDP limiter, expiry timer, encrypted full backup/restore, Online/CheckUser APIs, Telegram admin/trial/reseller bots, speed test, and optional x-ui installation.

**PLH VPNs Management 2027 — PLH VPN PANEL**
### Credit
- @sansoe2022
- @kiritosshxd
- @rust-ssh-manager
- @ssh-plus-manager
