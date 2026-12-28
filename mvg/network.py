import ipaddress
import re
import signal
import subprocess
import time
from pathlib import Path

from .common import (APP, BYPASS, IP_TYPE, ROOT, RUN, SLOTS, TUNNEL_TABLE, WG, XFRM,
                     XFRM_ID, execute, load_state, location_dir, locked,
                     namespace, output, pool, transit, veth, write_file)

UPSTREAM_LINK = "mvg-link"
PROBE = ("curl", "-4fsS", "--connect-timeout", "5", "--max-time", "10",
         "--resolve", "one.one.one.one:443:1.1.1.1",
         "https://one.one.one.one/cdn-cgi/trace")


def ns(slot, *args, **kwargs):
    return execute("ip", "netns", "exec", namespace(slot), *args, **kwargs)


def link_exists(name, slot=None):
    prefix = ["ip", "-n", namespace(slot)] if slot else ["ip"]
    return execute(*prefix, "link", "show", "dev", name, capture=True, check=False).returncode == 0


def apply_nft(spec, slot=None):
    runner = (lambda *args, **kwargs: ns(slot, *args, **kwargs)) if slot else execute
    # destroy is idempotent. Both statements run in one nft transaction.
    runner("nft", "-f", "-", data="destroy table inet mvg\n" + spec)


def host_firewall(uplink):
    forward = []
    nat = []
    for slot in SLOTS:
        host_veth = veth(slot)
        for ingress, kind in [(WG, "wg"), (XFRM, "ike")]:
            subnet = pool(slot, kind)
            forward.extend([
                f'iifname "{ingress}" ip saddr {subnet} ip daddr {BYPASS} oifname "{uplink}" accept',
                f'iifname "{uplink}" ip saddr {BYPASS} ip daddr {subnet} oifname "{ingress}" ct state established,related accept',
                f'iifname "{ingress}" ip saddr {subnet} oifname "{host_veth}" accept',
                f'iifname "{host_veth}" ip daddr {subnet} oifname "{ingress}" ct state established,related accept',
            ])
            nat.append(f'iifname "{ingress}" ip saddr {subnet} ip daddr {BYPASS} oifname "{uplink}" masquerade')
        forward.extend([
            f'iifname "{host_veth}" ip saddr {transit(slot)} oifname "{uplink}" accept',
            f'iifname "{uplink}" ip daddr {transit(slot)} oifname "{host_veth}" ct state established,related accept',
        ])
        nat.append(f'iifname "{host_veth}" ip saddr {transit(slot)} oifname "{uplink}" masquerade')

    return """table inet mvg {
        chain input {
            type filter hook input priority -20; policy accept;
            iifname { "mvg-wg", "mvg-ipsec" } drop
            iifname "mvg-h*" drop
        }
        chain forward {
            type filter hook forward priority -20; policy accept;
""" + "\n".join(forward) + """
            iifname { "mvg-wg", "mvg-ipsec" } drop
            iifname "mvg-h*" drop
            oifname { "mvg-wg", "mvg-ipsec" } drop
            oifname "mvg-h*" drop
        }
        chain postrouting {
            type nat hook postrouting priority srcnat - 10; policy accept;
""" + "\n".join(nat) + """
        }
    }"""


def namespace_firewall(slot):
    subnets = f"{{ {pool(slot)}, {pool(slot, 'ike')} }}"
    # Only WireGuard output is eligible for forwarding client traffic.
    # Traffic from the CLI and encrypted upstream WireGuard socket uses main.
    return f"""table inet mvg {{
        chain input {{
            type filter hook input priority -20; policy accept;
            iifname "{UPSTREAM_LINK}" ip saddr {subnets} drop
        }}
        chain forward {{
            type filter hook forward priority -20; policy drop;
            iifname "{UPSTREAM_LINK}" ip saddr {subnets} oifname "mvpn-*" tcp flags syn / syn,rst tcp option maxseg size > 1220 tcp option maxseg size set 1220
            iifname "mvpn-*" ip daddr {subnets} oifname "{UPSTREAM_LINK}" tcp flags syn / syn,rst tcp option maxseg size > 1220 tcp option maxseg size set 1220
            iifname "{UPSTREAM_LINK}" ip saddr {subnets} oifname "mvpn-*" accept
            iifname "mvpn-*" ip daddr {subnets} oifname "{UPSTREAM_LINK}" ct state established,related accept
        }}
        chain postrouting {{
            type nat hook postrouting priority srcnat; policy accept;
            iifname "{UPSTREAM_LINK}" ip saddr {subnets} oifname "mvpn-*" masquerade
        }}
    }}"""


def resolver_config():
    # systemd-resolved's localhost stub is unreachable in a network namespace.
    override = ROOT / "upstream-resolv.conf"
    if override.is_file():
        candidates = [override]
    else:
        candidates = [Path("/run/systemd/resolve/resolv.conf"), Path("/etc/resolv.conf")]
    for source in candidates:
        if not source.is_file():
            continue
        servers = []
        for line in source.read_text().splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    address = ipaddress.IPv4Address(fields[1])
                except ValueError:
                    continue
                if not (address.is_loopback or address.is_link_local or address.is_unspecified):
                    servers.append(f"nameserver {address}\n")
        if servers:
            return "".join(dict.fromkeys(servers))
    raise ValueError("Set a reachable IPv4 nameserver in upstream-resolv.conf in the gateway state directory.")


def setup_namespace(slot, resolvers):
    config = Path("/etc/netns") / namespace(slot) / "resolv.conf"
    if not config.exists() or config.read_text() != resolvers:
        # ip netns exec overlays this file in a private mount namespace.
        write_file(config, resolvers, 0o644)
    if not (Path("/run/netns") / namespace(slot)).exists():
        execute("ip", "netns", "add", namespace(slot))
    if not link_exists(veth(slot)):
        execute("ip", "link", "add", veth(slot), "type", "veth",
                "peer", "name", UPSTREAM_LINK, "netns", namespace(slot))
    execute("ip", "-4", "addr", "replace", f"{transit(slot, True)}/30", "dev", veth(slot))
    execute("ip", "link", "set", veth(slot), "up")
    ns(slot, "ip", "link", "set", "lo", "up")
    ns(slot, "ip", "-4", "addr", "replace", f"{transit(slot)}/30", "dev", UPSTREAM_LINK)
    ns(slot, "ip", "link", "set", UPSTREAM_LINK, "up")
    ns(slot, "ip", "-4", "route", "replace", "default", "via", transit(slot, True), "dev", UPSTREAM_LINK)
    ns(slot, "ip", "-4", "route", "replace", "unreachable", "default", "metric", "32767", "table", str(TUNNEL_TABLE))
    for kind in ("wg", "ike"):
        subnet = pool(slot, kind)
        ns(slot, "ip", "-4", "route", "replace", subnet, "via", transit(slot, True), "dev", UPSTREAM_LINK)
        ensure_rule(100 + (kind == "ike"), "iif", UPSTREAM_LINK, "from", subnet,
                    "lookup", str(TUNNEL_TABLE), slot=slot)
    apply_nft(namespace_firewall(slot), slot)
    ns(slot, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0",
       "net.ipv4.conf.default.rp_filter=0")


def ensure_rule(pref, *args, slot=None):
    runner = (lambda *cmd, **kwargs: ns(slot, *cmd, **kwargs)) if slot else execute
    prefix = ("ip", "-4", "rule")
    # Keep a matching persistent rule in place throughout a reconciliation.
    current = runner(*prefix, "show", "pref", str(pref), capture=True).stdout
    if not current.strip():
        runner(*prefix, "add", "pref", str(pref), *args)
        return
    expected = dict(zip(args[::2], args[1::2]))
    for line in current.splitlines():
        fields = line.split()[1:]
        criteria = dict(zip(fields[::2], fields[1::2]))
        if all(criteria.get(key) == value for key, value in expected.items()) and len(current.splitlines()) == 1:
            return
    raise ValueError(f"Routing priority {pref} is already in use. Inspect ip -4 rule show.")


def setup_host():
    route = output("ip", "-4", "route", "show", "default").splitlines()
    if len(route) != 1 or not (match := re.search(r"\bdev ([\w.-]+)", route[0])):
        raise ValueError("The gateway needs a single IPv4 default uplink.")
    uplink = match[1]
    if uplink.startswith("mvg-"):
        raise ValueError("The gateway uplink cannot be one of its own interfaces.")
    resolver = resolver_config()
    # Install the host firewall before assigning addresses or enabling forwarding.
    apply_nft(host_firewall(uplink))
    if not link_exists(WG):
        execute("ip", "link", "add", WG, "type", "wireguard")
    execute("wg", "set", WG, "private-key", str(ROOT / "server.wg"), "listen-port", "51820")
    execute("ip", "link", "set", WG, "mtu", "1280", "up")
    if not link_exists(XFRM):
        execute("ip", "link", "add", XFRM, "type", "xfrm", "if_id", str(XFRM_ID))
    execute("ip", "link", "set", XFRM, "mtu", "1280", "up")
    # XFRM traffic is interface-bound. No policy route applies to host output.
    for slot in SLOTS:
        setup_namespace(slot, resolver)
        for offset, ingress, kind in [(0, WG, "wg"), (1, XFRM, "ike")]:
            subnet = pool(slot, kind)
            execute("ip", "-4", "route", "replace", subnet, "dev", ingress)
            table = str(28000 + slot)
            execute("ip", "-4", "route", "replace", "unreachable", "default", "metric", "32767", "table", table)
            execute("ip", "-4", "route", "replace", "default", "via", transit(slot), "dev", veth(slot), "table", table)
            base = 18000 + slot * 4 + offset * 2
            ensure_rule(base, "iif", ingress, "from", subnet, "to", BYPASS, "lookup", "main")
            ensure_rule(base + 1, "iif", ingress, "from", subnet, "lookup", table)
    if output("sysctl", "-n", "net.ipv4.ip_forward") != "1":
        execute("sysctl", "-qw", "net.ipv4.ip_forward=1")


def cli(slot, *args, capture=False, check=True, timeout=90, state_slot=None):
    # Keep vendor state and caches separate, including token refresh.
    base = location_dir(slot if state_slot is None else state_slot)
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    return ns(slot, "env", "-i", "HOME=/root", "LANG=C.UTF-8",
              f"XDG_CONFIG_HOME={base / 'config'}", f"XDG_CACHE_HOME={base / 'cache'}",
              f"PATH={APP}/bin:/usr/sbin:/usr/bin:/sbin:/bin",
              str(APP / "vendor" / "mystvpn"), *args,
              capture=capture, check=check, timeout=timeout)


def live_tunnel(slot):
    result = ns(slot, "wg", "show", "interfaces", capture=True)
    tunnels = [name for name in result.stdout.split() if re.fullmatch(r"mvpn-[A-Za-z0-9_-]{1,10}", name)]
    return tunnels[0] if len(tunnels) == 1 else None


def clear_tunnels(slot):
    interfaces = ns(slot, "wg", "show", "interfaces", capture=True).stdout
    ns(slot, "ip", "-4", "rule", "flush", "pref", "102", check=False)
    for name in interfaces.split():
        if name.startswith("mvpn-"):
            ns(slot, "ip", "link", "del", name)


def probe(slot=None):
    if slot is None:
        response = execute(*PROBE, capture=True)
    else:
        tunnel = live_tunnel(slot)
        if not tunnel:
            raise ValueError("No upstream tunnel")
        response = ns(slot, *PROBE, "--interface", tunnel, capture=True)
    for line in response.stdout.splitlines():
        if line.startswith("ip="):
            return str(ipaddress.IPv4Address(line[3:]))
    raise ValueError("The independent IPv4 probe returned no address")


def slot_lock(slot):
    return locked(location_dir(slot) / "lock")


def worker(slot):
    location = load_state()["locations"][str(slot)]
    if location.get("type") != IP_TYPE:
        raise ValueError("Non-residential exits are disabled. Select a residential location.")
    # Explicitly clear any saved CLI city default; the gateway is country-only.
    args = ["connect", "--country", location["country"], "--ip-type", IP_TYPE, "--city="]
    stop = False
    health = RUN / f"picker-exit-{slot}" if "owner" in location else None

    def request_stop(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    with slot_lock(slot):
        try:
            if health:
                health.unlink(missing_ok=True)
            clear_tunnels(slot)
            retry = 5
            while not stop:
                try:
                    cli(slot, *args, timeout=50)
                    failures = 0
                    while not stop and failures < 2:
                        try:
                            address = probe(slot)
                            if health:
                                write_file(health, address)
                            if failures or retry:
                                print(f"Location {slot} live, exit {address}", flush=True)
                            failures = retry = 0
                        except (OSError, subprocess.SubprocessError, ValueError):
                            if health:
                                health.unlink(missing_ok=True)
                            failures += 1
                        for _ in range(15):
                            if stop:
                                break
                            time.sleep(1)
                except (subprocess.SubprocessError, ValueError) as error:
                    print(f"Location {slot} connection failed: {error}", flush=True)
                clear_tunnels(slot)
                retry = min(max(retry * 2, 5), 60)
                for _ in range(retry):
                    if stop:
                        break
                    time.sleep(1)
        finally:
            if health:
                health.unlink(missing_ok=True)
            try:
                cli(slot, "disconnect", check=False, timeout=15)
            finally:
                clear_tunnels(slot)
