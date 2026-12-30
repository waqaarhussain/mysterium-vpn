#!/bin/bash
set -euo pipefail
umask 077

if (( EUID != 0 )); then
    echo 'Run the installer with sudo.' >&2
    exit 1
fi
source /etc/os-release
if [[ "${ID:-}:${VERSION_ID:-}" != ubuntu:24.04 ]]; then
    echo 'This installer targets Ubuntu 24.04.' >&2
    exit 1
fi
mode=${1:---install}
case "$mode" in
    --install|--update) ;;
    *) echo 'Usage: install.sh [--install [VPN_ENDPOINT] | --update]' >&2; exit 2 ;;
esac

install -d -m 755 /opt/mysterium-gateway /opt/mysterium-gateway/releases
install -d -m 700 /var/lib/mysterium-gateway
exec 9>/var/lib/mysterium-gateway/install.lock
flock 9
base=/opt/mysterium-gateway
settings=/var/lib/mysterium-gateway/settings.json
endpoint=${2:-}
if [[ $mode == --install ]]; then
    if [[ -e "$settings" ]]; then
        echo 'Configuration already exists. Use sudo mvg-update. For an interrupted first installation, rerun with --update.' >&2
        exit 1
    fi
    if [[ -z "$endpoint" ]]; then
        detected=$(curl -4fsS --connect-timeout 5 --max-time 10 --resolve one.one.one.one:443:1.1.1.1 https://one.one.one.one/cdn-cgi/trace | sed -n 's/^ip=//p' || true)
        read -r -p "Public IPv4 address [${detected:-enter IP}]: " endpoint </dev/tty
        endpoint=${endpoint:-$detected}
    fi
    if ss -Hlun '( sport = :500 or sport = :4500 or sport = :51820 )' | grep -q .; then
        echo 'UDP 500, 4500 or 51820 is in use. Use a VPS with those ports available.' >&2
        exit 1
    fi
elif [[ ! -f "$settings" ]]; then
    echo 'No saved gateway configuration. Run the installer first.' >&2
    exit 1
else
    endpoint=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["endpoint"])' "$settings")
fi

# Never replace another web server or change its firewall.
if ! systemctl is-active --quiet mvg-caddy.service && ss -Hltn '( sport = :80 or sport = :443 )' | grep -q .; then
    echo 'TCP 80 or 443 is in use. Use a dedicated VPS or free both ports before installing Caddy.' >&2
    exit 1
fi
if ! systemctl is-active --quiet mvg-download.service && ss -Hltn 'sport = :18443' | grep -q .; then
    echo 'Local backend TCP port 18443 is in use.' >&2
    exit 1
fi
python3 - "$endpoint" <<'PY_CHECK'
import ipaddress, sys
try:
    address = ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    if not sys.argv[1] or "." not in sys.argv[1]:
        sys.exit("Enter the VPS public IPv4 address (or an existing public DNS hostname).")
else:
    if not address.is_global:
        sys.exit("The VPS needs a publicly routable IPv4 address for HTTPS.")
PY_CHECK

case "$(dpkg --print-architecture)" in
    amd64) arch=amd64; vendor_hash=22109e1e0fa3ad5aedb5f8b45f0d5e7133a7e599f557bac8eea2d8ac6aa717ef; caddy_hash=5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb ;;
    arm64) arch=arm64; vendor_hash=c6fce45bf72f31081cd150a22dda4142e76a3d0fd49d074b706df1a293265bc5; caddy_hash=5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165 ;;
    *) echo 'The gateway installer supports Ubuntu amd64 and arm64.' >&2; exit 1 ;;
esac
stage=$(mktemp -d "$base/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
curl -fsSL https://codeload.github.com/waqaarhussain/mysterium-vpn/tar.gz/refs/heads/main -o "$stage/source.tar.gz"
mkdir "$stage/app"
tar -xzf "$stage/source.tar.gz" -C "$stage/app" --strip-components=1 --no-same-owner
app=$stage/app
for script in "$app/install.sh" "$app/bin/mvg" "$app/bin/mvg-helper" "$app/bin/mvg-update" "$app/bin/new-device" "$app/bin/new-device-appletv"; do
    bash -n "$script"
done
python3 -m compileall -q "$app/mvg" "$app/bin/wg-quick"
myst_version=0.3.2
asset="mystvpn-linux-$arch.tar.gz"
curl -fsSL "https://github.com/mysteriumnetwork/mysteriumvpncli/releases/download/$myst_version/$asset" -o "$stage/$asset"
printf '%s  %s\n' "$vendor_hash" "$stage/$asset" | sha256sum --check --status
mkdir "$app/vendor"
tar -xzf "$stage/$asset" -C "$app/vendor" --no-same-owner mystvpn
chmod 755 "$app/vendor/mystvpn"
[[ "$("$app/vendor/mystvpn" version)" == *"$myst_version"* ]]
caddy_version=2.11.9
caddy_asset="caddy_${caddy_version}_linux_${arch}.tar.gz"
curl -fsSL "https://github.com/caddyserver/caddy/releases/download/v$caddy_version/$caddy_asset" -o "$stage/$caddy_asset"
printf '%s  %s\n' "$caddy_hash" "$stage/$caddy_asset" | sha256sum --check --status
tar -xzf "$stage/$caddy_asset" -C "$app/vendor" --no-same-owner caddy
chmod 755 "$app/vendor/caddy"
[[ "$("$app/vendor/caddy" version)" == "v$caddy_version"* ]]

if [[ $mode == --install ]]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates charon-systemd \
        curl iproute2 nftables openssl python3 qrencode strongswan-swanctl wireguard-tools
fi
getent group mvg-download >/dev/null || groupadd --system mvg-download
id mvg-download >/dev/null 2>&1 || useradd --system --gid mvg-download --no-create-home --shell /usr/sbin/nologin mvg-download
getent group mvg-caddy >/dev/null || groupadd --system mvg-caddy
id mvg-caddy >/dev/null 2>&1 || useradd --system --gid mvg-caddy --no-create-home --home-dir /var/lib/mvg-caddy --shell /usr/sbin/nologin mvg-caddy
chmod 755 "$app" "$app/bin" "$app/mvg" "$app/vendor"
find "$app/mvg" -type f -name '*.py' -exec chmod 644 {} +
chmod 644 "$app/mvg/"picker.{html,css,js}
chmod 755 "$app/bin/"*
release=$base/releases/${stage##*.}
mv "$app" "$release"
install -m 755 "$release/bin/mvg" "$release/bin/mvg-helper" "$release/bin/mvg-update" "$release/bin/new-device" "$release/bin/new-device-appletv" /usr/local/bin/
if [[ ! -e /usr/local/bin/helper && ! -L /usr/local/bin/helper ]]; then
    ln -s mvg-helper /usr/local/bin/helper
fi
install -m 644 "$release/units/"*.service "$release/units/"*.timer /etc/systemd/system/
ln -s "$release" "$stage/current"
mv -Tf "$stage/current" "$base/current"
systemctl daemon-reload
if [[ $mode == --install ]]; then
    /usr/local/bin/mvg init "$endpoint"
fi
# Migrate legacy hosting and city-specific exits before starting the web services.
# This preserves profile credentials and leaves country-only tunnels running.
if [[ $mode == --update ]]; then
    # Do not let the old picker accept requests during migration.
    systemctl stop mvg-picker-catalog.timer mvg-picker-catalog.service mvg-picker.service
    /usr/local/bin/mvg residential-only
fi
/usr/local/bin/mvg web-setup
systemctl enable --now strongswan.service mvg-gateway.service
systemctl enable mvg-download.service mvg-caddy.service
systemctl restart mvg-download.service
systemctl restart mvg-caddy.service
if [[ $mode == --update ]]; then
    for unit in mvg-picker.service mvg-picker-catalog.timer; do
        if systemctl is-enabled --quiet "$unit"; then
            systemctl start "$unit"
        fi
    done
fi
printf '\nCaddy is requesting a trusted HTTPS certificate for %s. Keep TCP 80 and 443 open.\n' "$endpoint"
ready=0
for attempt in $(seq 1 15); do
    if curl --noproxy '*' -fsS --connect-timeout 2 --max-time 4 --connect-to "$endpoint:443:127.0.0.1:443" "https://$endpoint/picker/" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 3
done
if (( ready )); then
    printf 'HTTPS ready: https://%s/picker/\n' "$endpoint"
    if [[ $mode == --install && -t 2 && ! -f /var/lib/mysterium-gateway/picker.json ]]; then
        printf 'Set up the picker now (shared admin password and Mysterium browser sign-in).\n'
        /usr/local/bin/mvg picker-setup </dev/tty || echo 'Resume picker setup with sudo mvg picker-setup.'
    fi
else
    echo 'HTTPS not verified yet. Caddy will keep retrying. Check sudo journalctl -u mvg-caddy -n 50 --no-pager.'
fi
if [[ ! -f /var/lib/mysterium-gateway/picker.json ]]; then
    echo 'Once HTTPS is ready, complete setup with sudo mvg picker-setup.'
elif [[ $mode == --update ]]; then
    echo 'Existing picker passwords are preserved. Sign in again if asked. Old browser-pairing installations must set the shared admin password once with sudo mvg picker-password.'
fi
# Keep active tunnels running across a source update. A reboot or a deliberate
# gateway service restart applies changed host networking.
printf '\nUse new-device for WireGuard devices, new-device-appletv for Apple TV, mvg-helper for the menu, or sudo mvg-update for updates.\n'
