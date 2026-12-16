# Mysterium VPN Gateway

An Ubuntu 24.04 VPS gateway for the official Mysterium VPN subscription. Select a saved location by connecting to its WireGuard or Apple TV IKEv2 profile. Each location has its own upstream WireGuard tunnel, network namespace, authorisation state and service. The helper supports ten location slots. Mysterium controls the account-side connection limit and the locations and IP types available to your account.

**Status:** Gateway code and local tests are available. Complete the two-location VPS checks below before using this as your regular VPN. Live subscription concurrency, packet forwarding and Apple TV interoperability require that test.

## Install

Use an Ubuntu 24.04 amd64 or arm64 VPS with native WireGuard, veth, XFRM interfaces, nftables and network namespaces. You need root access, an IPv4 default uplink, and free UDP ports 500, 4500 and 51820. A public DNS name pointing at the VPS is the simplest endpoint for Apple TV and HTTPS. An IPv4 endpoint is supported when the installation certificate matches the IP. Keep the provider console available for the first test.

```bash
curl -fsSL https://raw.githubusercontent.com/waqaarhussain/mysterium-vpn/main/install.sh | sudo bash
```

The installer asks for the public VPN endpoint. It installs strongSwan, WireGuard tooling, the gateway services and the official `mystvpn` 0.3.2 Linux binary. The installer checks the binary archive against a pinned release SHA-256. The gateway owns its own nftables table, interfaces and route tables. It enables IPv4 forwarding but leaves the host default route, DNS and SSH configuration in place. Existing host and provider firewall rules still apply.

| Protocol | Port | Use |
| --- | ---: | --- |
| UDP | 51820 | WireGuard |
| UDP | 500 and 4500 | Apple IKEv2 |
| TCP | 8443 | Optional HTTPS Apple profile downloads |
| TCP | 80 | Optional HTTP challenge when obtaining a certificate via Certbot standalone |

Keep the provider's existing SSH allowance. If your host firewall drops forwarding by default, it also needs scoped rules for the gateway's interfaces and ports. Use an unused host with no other IKEv2 service listening on those ports. The gateway reserves `10.8.1.0/24` to `10.8.10.0/24`, `10.9.1.0/24` to `10.9.10.0/24`, and a series of `/30` transit networks in `172.30.253.0/24`. Check for overlap with any networks on the VPS or devices before installing.

## Helper

Type `helper` to open the 12-option Mysterium menu. If another tool already owns `helper` on the VPS, type `mvg-helper`.

1. **Configure HTTPS.** Enter the paths to your existing certificate chain and private key.
2. **Set up location picker.** Authorise access to the Mysterium location catalogue and pair your admin browser.
3. **New device or fresh pairing link.** Create a WireGuard profile and private link, or enter an existing device name to issue a fresh link.
4. **Verify live exits.** Check the VPS IP and each saved location in parallel using an independent HTTPS IPv4 probe. Service status alone only shows local state.
5. **Manage location.** Start, pause, reauthorise or change the target. Changing the exit of a saved location keeps its profile credentials and display name.
6. **Sync missing profiles.** Retry generation or registration after an interrupted run. Profile files already created are reused.
7. **Add location.** Name the location, select residential or hosting, and approve the official browser authorisation when prompted. Pick a country and optionally an exact city/state identifier from the live CLI list. Complete authorisation separately for each location using the same subscription. Never share the browser approval URL or account token.
8. **Add client.** Save a device name. The helper generates its WireGuard and IKEv2 profiles for every saved location. When you add a location later, it generates profiles for every client already saved. A sync leaves existing keys and profiles intact.
9. **Show QR and Apple TV profile.** Select a client and location. Scan the compact QR with WireGuard or use the Apple profile. The profiles and QR contain private credentials.
10. **Create admin pairing link.** Print a fresh one-time admin pairing code.
11. **Refresh location catalogue.** Request up-to-date countries and cities.
12. **Update gateway.** Install the latest gateway release and reopen the menu.

Enabled upstream locations start after a reboot. The service checks actual upstream HTTPS traffic, retries a failed tunnel, and preserves the selected country, city and IP type when reconnecting. A paused location stays paused through reboot. The gateway never changes a location to another country as fallback.

## Apple TV HTTPS links

Install a **publicly trusted certificate** for the VPN hostname. This is independent of the IKEv2 certificate and client identity inside the Apple profile. If DNS points at the VPS and TCP 80 is free, one way to obtain the HTTPS certificate is:

```bash
sudo apt-get install certbot
sudo certbot certonly --standalone -d vpn.example.net
sudo mvg tls /etc/letsencrypt/live/vpn.example.net/fullchain.pem /etc/letsencrypt/live/vpn.example.net/privkey.pem
```

Open TCP 8443 for the device and request a link in helper option 9. Each link is a random bearer URL, expires after ten minutes and is cleared on reboot. The download service uses TLS, serves only minted profiles and omits access logging. Keep the URL private while it is valid. Re-run `mvg tls` after certificate renewal or use the same command in the certificate's deploy hook. You can also securely transfer the local `.mobileconfig` file instead.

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

The updater installs a staged source revision and the checksum-pinned vendor binary. It leaves saved locations, browser authorisations, keys, profiles and TLS credentials in `/var/lib/mysterium-gateway`. Running tunnels stay up during a code update. When release notes call for a networking change, `sudo systemctl restart mvg-gateway.service` applies it and restarts the enabled location services that were running. Back up the private state directory securely if you need to move or recover the gateway.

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

Run the installer above for a new VPS or update an existing gateway with `sudo mvg-update`. Set up trusted HTTPS as described above and open TCP 8443. Use a hostname with one stable public IPv4 address and a matching certificate.

1. Run `sudo mvg picker-setup`. Enter your admin PIN locally and approve the Mysterium browser request for catalogue access. Open the printed **admin picker URL** and enter the one-time admin pairing code on your own browser. Tap **Admin** and enter your PIN to unlock the device list.
2. Run `new-device` or choose **3 New device** in `mvg-helper`. Enter the device name. Approve the official Mysterium sign-in if prompted. The command prints a half-height terminal QR for the WireGuard profile and a private device link. Scan the QR into WireGuard and give the link to that device’s user. If your terminal is narrow, widen it to keep the QR from wrapping. The saved `.conf` path is also printed.
3. The device’s private link pairs its browser automatically when opened within 15 minutes. After pairing, that browser can revisit the picker and choose its country, city and IP type or disconnect. Run `new-device` with the same name to issue a fresh link with the same profile. Admin can view all registered devices, including any marked **Setup needed**.
4. Use the **Connect** and **Disconnect** buttons to start or stop the device's Mysterium exit. The user can also turn WireGuard itself off in the WireGuard app. Disconnecting in the picker blocks ordinary tunnel internet until another exit connects. The existing `45.88.89.23` exception still applies. The picker profile sends traffic to the VPS's public IPv4 address outside WireGuard so the HTTPS control page can be reached during an exit outage, subject to the device having working DNS.

Every picker device has a dedicated location slot. The ten slots are shared with existing fixed-location profiles. The catalogue can show more destinations than the number of available slots. The hourly timer refreshes residential and hosting countries plus cities for configured and recently viewed countries. Opening a country loads its cities on demand. Connecting verifies the target again while the current tunnel is still up. This version uses the existing VPS HTTPS endpoint. The admin PIN is entered on the VPS and stored as a salted hash. It only unlocks a browser already paired with an admin code. `sudo mvg picker-admin` issues a new admin pairing code.

The initial VPS acceptance test should use two picker devices. Switch one while the other streams. Confirm the other exit remains healthy, the picker loads when its own exit is disconnected, and each device browser sees only its device. Also verify **Admin** can switch or disconnect both devices after entering the PIN.
