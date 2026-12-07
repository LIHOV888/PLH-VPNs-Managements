#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "Installation failed at line $LINENO. Review the error above before retrying." >&2' ERR
[[ ${EUID} -eq 0 ]] || { echo 'Run this installer as root.' >&2; exit 1; }
source /etc/os-release
case "$ID" in
  ubuntu) [[ ${VERSION_ID%%.*} -ge 20 ]] || { echo 'Ubuntu 20.04 or later is required.' >&2; exit 1; } ;;
  debian) [[ ${VERSION_ID%%.*} -ge 12 ]] || { echo 'Debian 12 or later is required.' >&2; exit 1; } ;;
  *) echo 'Only Ubuntu 20.04+ and Debian 12+ are supported.' >&2; exit 1 ;;
esac
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ -f "$src/vpnmanager/manager.py" ]] || { echo 'Clone the complete repository before running install.sh.' >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'A running systemd server is required.' >&2; exit 1; }
# An old installation can own the same ports, cron jobs and accounts. Do not overwrite it.
if [[ -d /etc/SSHPlus || -d /etc/VPNManager ]]; then
  echo 'Legacy installation detected. Use a fresh server; see docs/MIGRATION.md.' >&2
  exit 1
fi
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8
restore_url=''
restore_args=()
auto_setup=0
auto_args=()
if [[ ${1:-} == --restore-url ]]; then
  [[ -n ${2:-} ]] || { echo '--restore-url requires an encrypted backup URL.' >&2; exit 1; }
  restore_url=$2
  shift 2
  restore_args=("$@")
elif [[ ${1:-} == --auto ]]; then
  auto_setup=1
  shift
  auto_args=("$@")
elif [[ ${1:-} == --fresh ]]; then
  shift
elif [[ ! -f /etc/vpnmanager/config.json ]] && { : </dev/tty; } 2>/dev/null; then
  while true; do
    printf '\nPLH VPNs Management 2027 (PLH VPN PANEL)\n1) Fresh installation\n2) Restore from encrypted backup URL\nSelect [1]: ' >/dev/tty
    IFS= read -r install_mode </dev/tty || { echo 'Installer input closed.' >&2; exit 1; }
    install_mode=${install_mode//[[:space:]]/}
    case ${install_mode:-1} in
      1|01) echo 'Fresh installation selected. Installing packages...' >/dev/tty; break ;;
      2|02) printf 'Backup URL: ' >/dev/tty; IFS= read -r restore_url </dev/tty
         restore_url=${restore_url//[[:space:]]/}
         [[ -n "$restore_url" ]] || { echo 'A backup URL is required.' >&2; exit 1; }
         echo 'Restore selected. Preparing required packages...' >/dev/tty; break ;;
      *) echo 'Choose 1 or 2. Please try again.' >/dev/tty ;;
    esac
  done
fi
printf '[1/3] Installing required system packages...\n'
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends python3 openssh-server openssl ca-certificates iproute2 procps squid stunnel4 openvpn easy-rsa iptables util-linux
install -d -m 0755 /usr/local/lib/vpnmanager
printf '[2/3] Installing manager source and launchers...\n'
install -m 0644 "$src"/vpnmanager/*.py /usr/local/lib/vpnmanager/
install -d -m 0755 /usr/local/lib/vpnmanager/assets
install -m 0644 "$src/vpnmanager/assets/openvpn-shared.zip" /usr/local/lib/vpnmanager/assets/
install -d -m 0755 /usr/local/lib/vpnmanager/Modulos
install -m 0755 "$src"/Modulos/* /usr/local/lib/vpnmanager/Modulos/
install -d -m 0700 /etc/vpnmanager /var/lib/vpnmanager /var/lib/vpnmanager/backups
cat > /usr/local/bin/vpnmanager <<'WRAPPER'
#!/usr/bin/env bash
exec python3 -B /usr/local/lib/vpnmanager/manager.py "$@"
WRAPPER
chmod 0755 /usr/local/bin/vpnmanager
if [[ -f /usr/local/bin/udpmanager ]] && ! head -c 128 /usr/local/bin/udpmanager | grep -q 'vpnmanager udp-menu'; then
  cp -an /usr/local/bin/udpmanager /var/lib/vpnmanager/backups/udpmanager.before-vpnmanager
fi
cat > /usr/local/bin/udpmanager <<'WRAPPER'
#!/usr/bin/env bash
exec /usr/local/bin/vpnmanager udp-menu
WRAPPER
chmod 0755 /usr/local/bin/udpmanager
cat > /usr/local/bin/plhworker <<'WRAPPER'
#!/usr/bin/env bash
if [ "$#" -eq 0 ]; then set -- worker; fi
exec /usr/local/bin/vpnmanager "$@"
WRAPPER
chmod 0755 /usr/local/bin/plhworker
for alias in menu vpnmenu plhvpn plhpanel; do
  if [[ -e /usr/local/bin/$alias && ! -L /usr/local/bin/$alias ]]; then
    cp -an "/usr/local/bin/$alias" "/var/lib/vpnmanager/backups/$alias.before-install"
  fi
  ln -sfn /usr/local/bin/vpnmanager "/usr/local/bin/$alias"
done
printf '[3/3] Initializing PLH VPN PANEL services...\n'
vpnmanager initialize
if [[ $auto_setup -eq 1 ]]; then
  vpnmanager auto-setup "${auto_args[@]}"
fi
if [[ -n "$restore_url" ]]; then
  if { : </dev/tty; } 2>/dev/null; then
    vpnmanager restore "$restore_url" "${restore_args[@]}" </dev/tty
  else
    vpnmanager restore "$restore_url" "${restore_args[@]}"
  fi
fi
if [[ -z "$restore_url" ]]; then
  vpnmanager refresh-limiter
  vpnmanager refresh-udp
  vpnmanager refresh-banner
  for service in vpnmanager-tunnel vpnmanager-online vpnmanager-watchdog.timer \
    vpnmanager-bot-admin vpnmanager-bot-trial vpnmanager-bot-reseller; do
    if systemctl is-active --quiet "$service"; then
      systemctl restart "$service"
    fi
  done
fi
printf '\nPLH VPNs Management 2027 (PLH VPN PANEL) installation complete.\n'
printf 'Run: sudo plhvpn, sudo plhpanel, sudo menu, or sudo vpnmanager (Worker Hub: 36 or plhworker).\n'
printf 'Original SSHPlus numbering is preserved. Connection mode: 10; Worker Hub: 36; back: 00; more: 22.\n'
