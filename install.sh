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
        read -r -p 'Public VPN DNS name or IPv4 address: ' endpoint </dev/tty
    fi
    if ss -Hlun '( sport = :500 or sport = :4500 or sport = :51820 )' | grep -q .; then
        echo 'UDP 500, 4500 or 51820 is in use. Use a VPS with those ports available.' >&2
        exit 1
    fi
elif [[ ! -f "$settings" ]]; then
    echo 'No saved gateway configuration. Run the installer first.' >&2
    exit 1
fi

case "$(dpkg --print-architecture)" in
    amd64) arch=amd64; vendor_hash=22109e1e0fa3ad5aedb5f8b45f0d5e7133a7e599f557bac8eea2d8ac6aa717ef ;;
    arm64) arch=arm64; vendor_hash=c6fce45bf72f31081cd150a22dda4142e76a3d0fd49d074b706df1a293265bc5 ;;
    *) echo 'The gateway installer supports Ubuntu amd64 and arm64.' >&2; exit 1 ;;
esac
stage=$(mktemp -d "$base/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
curl -fsSL https://codeload.github.com/waqaarhussain/mysterium-vpn/tar.gz/refs/heads/main -o "$stage/source.tar.gz"
mkdir "$stage/app"
tar -xzf "$stage/source.tar.gz" -C "$stage/app" --strip-components=1 --no-same-owner
app=$stage/app
for script in "$app/install.sh" "$app/bin/mvg" "$app/bin/mvg-helper" "$app/bin/mvg-update" "$app/bin/new-device"; do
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

if [[ $mode == --install ]]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates charon-systemd \
        curl iproute2 nftables openssl python3 qrencode strongswan-swanctl wireguard-tools
fi
getent group mvg-download >/dev/null || groupadd --system mvg-download
id mvg-download >/dev/null 2>&1 || useradd --system --gid mvg-download --no-create-home --shell /usr/sbin/nologin mvg-download
chmod 755 "$app" "$app/bin" "$app/mvg" "$app/vendor"
find "$app/mvg" -type f -name '*.py' -exec chmod 644 {} +
chmod 644 "$app/mvg/"picker.{html,css,js}
chmod 755 "$app/bin/"*
release=$base/releases/${stage##*.}
mv "$app" "$release"
install -m 755 "$release/bin/mvg" "$release/bin/mvg-helper" "$release/bin/mvg-update" "$release/bin/new-device" /usr/local/bin/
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
systemctl enable --now strongswan.service mvg-gateway.service
if [[ $mode == --update ]]; then
    systemctl try-restart mvg-picker.service mvg-download.service
fi
# Keep active tunnels running across a source update. A reboot or a deliberate
# gateway service restart applies changed host networking.
printf '\nUse mvg-helper for the menu. Use sudo mvg-update for future updates.\n'
