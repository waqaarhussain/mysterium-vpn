# Mysterium VPN Gateway

An Ubuntu 24.04 VPS gateway for the official Mysterium VPN subscription. Select a saved location by connecting to its WireGuard or Apple TV IKEv2 profile. Each location has its own upstream WireGuard tunnel, network namespace, authorisation state and service. The helper supports ten location slots. Mysterium controls the account-side connection limit and the residential locations available to your account. Only residential exits are permitted by the gateway.

**Status:** Gateway code and local tests are available. Complete the two-location VPS checks below before using this as your regular VPN. Live subscription concurrency, packet forwarding, public IP certificate issuance and Apple TV interoperability require that test.

## Install

Use an Ubuntu 24.04 amd64 or arm64 VPS with native WireGuard, veth, XFRM interfaces, nftables and network namespaces. You need root access, a stable public IPv4 address, an IPv4 default uplink, free UDP ports 500, 4500 and 51820, and free TCP ports 80 and 443. **No hostname or DNS record is required.** Open the ports in the VPS provider and host firewalls before installing. Keep the provider console available for the first test.

```bash
curl -fsSL https://raw.githubusercontent.com/waqaarhussain/mysterium-vpn/main/install.sh | sudo bash
```

The installer detects and offers your VPS public IPv4 address (press Enter to accept). It installs strongSwan, WireGuard tooling, the gateway services, the official `mystvpn` 0.3.2 Linux binary and Caddy 2.11.9. Both vendor archives are verified against pinned release SHA-256 digests. Caddy requests a public Let's Encrypt IP certificate using the short-lived profile and renews it automatically; it does not use a self-signed certificate. Its unprivileged web backend listens on loopback TCP 18443 only. No manual certificate setup, domain name or Certbot is needed.

When HTTPS is ready, the interactive installer offers first-time picker setup. Enter an admin PIN/password and approve the official browser sign-in. If HTTPS is not ready yet, allow Caddy to retry, then run `sudo mvg picker-setup`. The picker will be at `https://YOUR_PUBLIC_IP/picker/`. Existing installations with a public DNS endpoint remain supported.

To specify an IP rather than accept auto-detection, append the arguments below (replace the example IP):

```bash
curl -fsSL https://raw.githubusercontent.com/waqaarhussain/mysterium-vpn/main/install.sh | sudo bash -s -- --install YOUR_PUBLIC_IP
```

The gateway owns its own nftables table, interfaces and route tables. It enables IPv4 forwarding but leaves the host default route, DNS and SSH configuration in place. Existing host and provider firewall rules still apply.

| Protocol | Port | Use |
| --- | ---: | --- |
| UDP | 51820 | WireGuard |
| UDP | 500 and 4500 | Apple IKEv2 |
| TCP | 80 | Public ACME HTTP challenge and HTTPS redirects |
| TCP | 443 | Caddy HTTPS picker and Apple profile downloads |

Keep the provider's existing SSH allowance. If your host firewall drops forwarding by default, it also needs scoped rules for the gateway's interfaces and ports. Use an unused host with no other IKEv2 or web service listening on those ports. The installer will not replace an existing web server. The gateway reserves `10.8.1.0/24` to `10.8.10.0/24`, `10.9.1.0/24` to `10.9.10.0/24`, and a series of `/30` transit networks in `172.30.253.0/24`. Check for overlap with any networks on the VPS or devices before installing.

## Helper

Type `helper` to open the 13-option Mysterium menu. If another tool already owns `helper` on the VPS, type `mvg-helper`.

1. **Restart automatic Caddy HTTPS.** Normally no action is required; Caddy automatically obtains and renews certificates.
2. **Set up location picker.** Authorise access to the Mysterium location catalogue and pair your admin browser.
3. **New WireGuard device or fresh pairing link.** Create a WireGuard profile and private link, or enter an existing device name to issue a fresh link.
4. **Verify live exits.** Check the VPS IP and each saved location in parallel using an independent HTTPS IPv4 probe. Service status alone only shows local state.
5. **Manage location.** Start, pause, reauthorise or change the target. Changing the exit of a saved location keeps its profile credentials and display name.
6. **Sync missing profiles.** Retry generation or registration after an interrupted run. Profile files already created are reused.
7. **Add location.** Name the location and approve the official browser authorisation when prompted. Pick a country from the live CLI list, sorted by country name. City targeting is disabled. Complete authorisation separately for each location using the same subscription. Never share the browser approval URL or account token.
8. **Add client.** Save a device name. The helper generates its WireGuard and IKEv2 profiles for every saved location. When you add a location later, it generates profiles for every client already saved. A sync leaves existing keys and profiles intact.
9. **Show QR and Apple TV profile.** Select a client and location. Scan the compact QR with WireGuard or use the Apple profile. The profiles and QR contain private credentials.
10. **Create admin pairing link.** Print a fresh one-time admin pairing code.
11. **Refresh location catalogue.** Request up-to-date countries.
12. **Update gateway.** Install the latest gateway release and reopen the menu.
13. **New Apple TV or fresh profile link.** Register a standard Apple TV device and print its IKEv2 download and private picker links immediately.

Enabled upstream locations start after a reboot. The service checks actual upstream HTTPS traffic, retries a failed tunnel, and preserves the selected residential country when reconnecting. A paused location stays paused through reboot. The gateway never changes a location to another country as fallback.

## Apple TV HTTPS links

Caddy automatically provides publicly trusted HTTPS for the same public IPv4 address used by the gateway. This certificate is independent of the IKEv2 certificate and client identity inside the Apple profile.

Run `new-device-appletv` once HTTPS is ready (or use helper option 13). Enter the name of the Apple TV. The command registers a standard, device-only picker identity, performs the subscription authorisation if needed, and prints its IKEv2 profile download link directly, with no WireGuard QR or admin question. Run it with the exact same name to reissue the link without replacing the profile or consuming another location. Helper option 9 can also regenerate a link for an existing profile. Each link is a random bearer URL on TCP 443, expires after ten minutes and is cleared on reboot. The backend serves only minted profiles, and access logging is disabled. Keep the URL private while it is valid. You can also securely transfer the local `.mobileconfig` file instead.

If HTTPS is not working, check the public IP and inbound TCP 80/443, then inspect:

```bash
sudo systemctl status mvg-caddy mvg-download --no-pager
sudo journalctl -u mvg-caddy -n 50 --no-pager
```

Let's Encrypt IP certificates last 160 hours and Caddy renews them automatically. Keep the VPS online, its IP stable and the validation ports reachable.

## Routing and DNS

- Ordinary VPN client IPv4 traffic can only leave through its location's Mysterium tunnel. The VPS routes SSH, WireGuard listeners, IKEv2 listeners and management traffic through its usual uplink.
- Traffic from VPN clients destined for `45.88.89.23` retains the original YouTube exception. It uses the VPS uplink even while an upstream location is down.
- WireGuard profiles have no DNS field. IKEv2 does not advertise a DNS server. The Apple profile asks the device to retain directly attached local network routes. A device's resolver choice and its packet route are separate. A public resolver can still be reached through the VPN, and client OS policy determines whether a LAN resolver remains reachable locally. Check your iPhone and Apple TV with their actual network settings.
- The gateway has IPv4 Mysterium egress. The profiles request both address families to capture IPv6. The gateway drops forwarded IPv6 rather than sending it over the VPS uplink. Verify both address families from each device before relying on the profile's leak protection. A device that disconnects from the gateway follows that device's own VPN policy.
- The upstream CLI control plane uses separate per-namespace resolver files. It automatically selects IPv4 nameservers from the VPS resolver configuration. If needed, put reachable IPv4 nameserver entries in `/var/lib/mysterium-gateway/upstream-resolv.conf` and restart the gateway service.

## Update

```bash
sudo mvg-update
```

The updater installs a staged source revision and the checksum-pinned vendor binaries. Saved locations, browser authorisations, keys and profiles remain in `/var/lib/mysterium-gateway`; Caddy certificate state lives in `/var/lib/mvg-caddy`. Existing country-only residential tunnels stay up during a code update. Older city-specific slots are converted to country-only selection and active city-specific slots are restarted once. Legacy non-residential slots are stopped, disabled, converted to residential with their previous country and no city filter, and left paused until a residential target is chosen. The web endpoint moves from port 8443 to standard HTTPS port 443; update old bookmarks and open TCP 80/443. Existing WireGuard profiles and paired browser sessions for the same endpoint are retained. When release notes call for a networking change, `sudo systemctl restart mvg-gateway.service` applies it and restarts the enabled location services that were running. Back up both private state directories securely if you need to move or recover the gateway.

## First deployment checks

1. Record the VPS public IPv4 and keep an SSH session open. Add two distinct locations. Approve both against the same subscription.
2. Run `sudo mvg verify` and confirm that both respond, their observed public IPv4 addresses match the intended exits, and the VPS IPv4 is unchanged. Repeat after reauthorising or restarting one of the locations. Confirm the other location continues working. Repeat up to your account limit before relying on ten concurrent sessions. CLI state isolation is tested locally, while the provider's admission and session behaviour can only be measured against the live account.
3. Connect two devices at the same time, one via WireGuard and one via Apple TV IKEv2, with profiles for different exits. Compare each public IP with the helper output. Test Apple profile import, local DNS, IPv6 and streaming on the actual devices.
4. Pause one location while a client is still connected to its gateway profile. Ordinary internet traffic from that client should stop. The other location, SSH and the `45.88.89.23` direct route should continue working. For the last check, observe packets for that address on the VPS uplink even if the destination doesn't respond.
5. Resume the paused location, test service recovery and reboot the VPS. Confirm both authorised locations return, both client profiles work without reinstalling, and SSH still uses its original route. Run the updater and confirm the same profiles still connect.

```bash
sudo mvg verify
sudo systemctl status mvg-gateway.service --no-pager
sudo journalctl -u mvg-location@1.service -n 75 --no-pager
sudo wg show mvg-wg
sudo swanctl --list-sas
```

## References

The [WireGuard/IKEv2 proxy](https://github.com/waqaarhussain/wireguard-ikev2-proxy) is the foundation for the client/location model, source routing, Apple certificate profiles, menu, QR and direct exception. The [WireGuard server](https://github.com/waqaarhussain/wireguard-server) is the reference for standalone WireGuard peers and no-pushed-DNS configuration. The upstream client is the [official Mysterium subscription CLI](https://github.com/mysteriumnetwork/mysteriumvpncli/tree/0.3.2). Its named presets share one active tunnel. This gateway gives each slot a separate state directory, including the upstream keypair and token, and runs the CLI behind a WireGuard adapter that confines the routes and keeps the vendor DNS configuration away from the host.

## Local tests

```bash
python3 -m unittest discover -s tests -v
```

The profile generation test needs `wg` and `openssl`. To include the official CLI state test, set `MVG_TEST_CLI` to the path of the downloaded 0.3.2 executable.

To reproduce the ten-session test against the official CLI source and its mock backend:

```bash
git clone --depth 1 --branch 0.3.2 https://github.com/mysteriumnetwork/mysteriumvpncli.git /tmp/mystvpn-032-test
cp tests/isolated_cli_test.go /tmp/mystvpn-032-test/cmd/mystvpn/gateway_isolation_test.go
(cd /tmp/mystvpn-032-test && go test ./... && go test ./cmd/mystvpn -run '^TestGatewayTenIndependentMockSessions$' -v)
```

The mock test authorises ten CLI processes, confirms ten different WireGuard keys and reconnects one slot with the other nine sessions intact. The fake tunnel runner leaves network interfaces alone. The gateway tests exercise routing rule generation, real WireGuard keys, Apple plist and PKCS#12 generation, profile backfill in both directions, and tokenised HTTPS downloads. Linux kernel routing and strongSwan handshakes still require the VPS validation above.

## Mobile location picker

Run the installer above for a new VPS or update an existing gateway with `sudo mvg-update`. Caddy sets up automatic public-IP HTTPS; open TCP 80 and 443. No hostname needed.

1. If setup was not completed during installation, run `sudo mvg picker-setup`. Enter your admin PIN locally and approve the Mysterium browser request for catalogue access. Open the printed **admin picker URL** in the browser you want to authorise (including on your phone). Tap **Admin**, enter the one-time admin pairing code from the VPS, then enter your PIN. No laptop browser is required.
2. For iPhone, iPad, Android, Windows, macOS and other WireGuard-capable devices, run `new-device` or choose **3 New WireGuard device** in `mvg-helper`. Enter the device name. Answer **Is this an admin device?**: choose Yes only for a trusted controller whose newly paired browsers should manage every device without a PIN; choose No for a device whose browsers should manage that device only. Approve the official Mysterium sign-in if prompted. The command prints a half-height terminal QR for the WireGuard profile and a private device link. Scan the QR into WireGuard and give the link to that device’s user. If your terminal is narrow, widen it to keep the QR from wrapping. The saved `.conf` path is also printed.
3. The device’s private link pairs its browser automatically when opened within 15 minutes. After pairing, that browser can revisit the picker and choose its residential country from the alphabetically sorted list or disconnect. Run `new-device` with the same name to issue a fresh one-time link with the same profile. Each link pairs one browser; issuing another link or pairing another browser does not invalidate the other browsers. Choosing Yes for an existing device requires opening a fresh link to grant PIN-free admin; choosing No immediately removes such admin authority from all that device’s previous sessions. Admin can view all registered devices, including any marked **Setup needed**.
4. On the compact **VPN Location** page, the device count is shown above the cards. Each card has a full-width device name, aligned status indicator, country selector and equal-size **Connect** and **Disconnect** buttons. Use those buttons to start or stop the device's Mysterium exit. Residential-only enforcement remains active even though the picker does not display a separate label. You can leave the device's WireGuard or IKEv2 connection enabled while changing the exit.

### Control an Apple TV from a phone

Run `new-device-appletv` to register the Apple TV with its own slot. Enter a unique name such as Living Room Apple TV, approve the subscription request if prompted, then install the IKEv2 profile from the printed 10-minute HTTPS link. No WireGuard QR or admin question is printed; the Apple TV picker identity is standard by default. Any already paired admin browser can control the Apple TV immediately, with no need to open the optional private device-only picker link. Use that link only for a browser that should control the Apple TV alone. On your and your spouse’s trusted admin phones, use `new-device`, choose Yes for admin, and open their new private links. Both can control the Apple TV and all other devices independently. A normal browser can be paired to one device identity at a time. The two registration commands select the appropriate setup output while preserving the underlying dual-protocol profile storage and existing credentials.

Leave the gateway VPN enabled on the Apple TV or iPhone, then select a country and connect on the picker. Disconnecting in the picker stops only that upstream exit; it does not disable the device's gateway tunnel or the other slots. While disconnected, ordinary routed internet is blocked until an exit connects again. The existing `45.88.89.23` exception still applies, WireGuard excludes the VPS public IPv4 address so the HTTPS picker remains reachable, and the Apple profile excludes directly attached local networks. VPN control packets and traffic outside the client's VPN routes are not blocked. If the VPN itself is disabled, the device follows its own network policy. Test this on the actual iPhone and Apple TV before relying on the behaviour.

Every picker device has a dedicated location slot. The ten slots are shared with existing fixed-location profiles. The catalogue can show more destinations than the number of available slots. The hourly timer refreshes the residential country catalogue. City-specific selection is disabled. Connecting verifies the target again while the current tunnel is still up. All devices use the same Caddy HTTPS endpoint with separate private browser sessions. The traditional admin PIN is entered on the VPS and stored as a salted hash; it unlocks a browser paired with a traditional admin code for 15 minutes. `sudo mvg picker-admin` issues a new one-time code. Multiple traditional admin browsers can be paired simultaneously. Trusted admin device links grant PIN-free access to all devices, so never share them except with fully trusted administrators. Every paired browser has a separate secure cookie valid for up to 90 days. `sudo mvg picker-revoke` revokes all browser sessions and unused links for a selected device or the traditional PIN-based admin identity without changing VPN profiles or tunnel state. Re-pair remaining trusted browsers afterwards if needed.

The initial VPS acceptance test should use two picker devices. Switch one while the other streams. Confirm the other exit remains healthy, the picker loads when its own exit is disconnected, and each device browser sees only its device. Also verify **Admin** can switch or disconnect both devices after entering the PIN.
