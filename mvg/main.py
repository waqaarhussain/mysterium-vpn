import argparse
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from . import download, network, picker, profiles
from .common import ROOT, SLOTS, IP_TYPE, execute, load_state, locked, save_state, validate_endpoint, write_file


def next_id(items, choices):
    for number in choices:
        if str(number) not in items:
            return str(number)
    raise ValueError("Capacity reached.")


def name_prompt(label, existing):
    name = input(label).strip()
    if not name or len(name) > 50 or not name.isprintable():
        raise ValueError("Use a printable name of 1 to 50 characters.")
    if name.casefold() in (item.casefold() for item in existing):
        raise ValueError("That name is already saved.")
    return name


def systemctl(*args, **kwargs):
    return execute("systemctl", *args, **kwargs)


def unit(slot):
    return f"mvg-location@{slot}.service"


def initialize(endpoint):
    if (ROOT / "settings.json").exists():
        raise ValueError("Already configured. Run mvg-update or mvg sync.")
    state = {"endpoint": validate_endpoint(endpoint), "locations": {}, "clients": {}}
    save_state(state)


def choose(items, label, display=str):
    if not items:
        raise ValueError(f"No {label.lower()} saved yet.")
    for number, value in items.items():
        print(f"  {number}  {display(value)}")
    number = input(f"{label}: ").strip()
    if number not in items:
        raise ValueError("Select a number from the list.")
    return number


def location_label(location):
    return f'{location["name"]} ({location["country"]}, {location["type"]})'


def country_listing(slot, kind, auto_auth):
    countries = network.cli(slot, "countries", "--ip-type", kind, capture=True, check=False)
    if countries.returncode and auto_auth and "auth" in countries.stderr.lower():
        print("Open the URL below and approve this device or location with your Mysterium subscription.",
              flush=True)
        network.cli(slot, "auth", timeout=330)
        countries = network.cli(slot, "countries", "--ip-type", kind, capture=True, check=False)
    if countries.returncode:
        raise ValueError(countries.stderr.strip() or "Country list unavailable. Check subscription authentication.")
    return countries.stdout


def country_codes(listing):
    # The CLI prints up to two columns of two-letter codes and country names.
    return re.findall(r"(?:^| {4,})([A-Z]{2}) {2,}", listing, re.MULTILINE)


def initial_device_target(slot):
    with network.slot_lock(slot):
        available = country_codes(country_listing(slot, IP_TYPE, auto_auth=True))
        if available:
            return {"type": IP_TYPE, "country": "GB" if "GB" in available else sorted(available)[0],
                    "city": ""}
    raise ValueError("Mysterium returned no available countries for this device.")


def available_target(slot, auto_auth):
    kind = IP_TYPE
    with network.slot_lock(slot):
        countries = country_listing(slot, kind, auto_auth)
        entries = picker.country_entries(countries.partition("\n\n")[2])
        available = country_codes(countries)
        if entries and set(entries) == set(available):
            for code, name in entries.items():
                print(f"  {code}  {name}")
        else:
            print(countries.rstrip())
        country = input("Country code: ").strip().upper()
        if country not in country_codes(countries):
            raise ValueError("Choose a country code from the current list.")
    return {"country": country, "city": "", "type": kind}


def start_location(slot):
    if load_state()["locations"][str(slot)].get("type") != IP_TYPE:
        raise ValueError("Select a residential exit before resuming this location.")
    if systemctl("is-active", "--quiet", "mvg-gateway.service", check=False).returncode:
        raise ValueError("Start mvg-gateway.service before resuming a location.")
    systemctl("enable", "--now", unit(slot))
    print(f"Location {slot} is starting. Verify its live exit in option 4.")


def pause_location(slot):
    systemctl("disable", "--now", unit(slot))


def add_location(state):
    slot = next_id(state["locations"], SLOTS)
    name = name_prompt("Location name: ", [location["name"] for location in state["locations"].values()])
    location = available_target(int(slot), auto_auth=True)
    state["locations"][slot] = {"name": name, **location}
    save_state(state)
    profiles.sync_profiles(state)
    start_location(slot)


def add_client(state):
    number = next_id(state["clients"], range(2, 255))
    name = name_prompt("Client name: ", state["clients"].values())
    state["clients"][number] = name
    save_state(state)
    profiles.sync_profiles(state)
    print(f"Saved {name}. Profiles are available for {len(state['locations'])} locations.")


def show_profile(state):
    number = choose(state["clients"], "Client")
    locations = {slot: location for slot, location in state["locations"].items()
                 if location.get("owner", number) == number}
    slot = choose(locations, "Location", location_label)
    profile = profiles.pair_dir(int(slot), int(number))
    print(f"WireGuard: {profile / 'wireguard.conf'}")
    print(f"Apple TV: {profile / 'apple.mobileconfig'}")
    print_wireguard_qr(profile / "wireguard.conf")
    if input("Create a 10-minute HTTPS Apple TV download link? [y/N] ").strip().lower() == "y":
        print(download.publish(profile / "apple.mobileconfig", state["endpoint"]), flush=True)


def manage_location(state):
    slot = choose(state["locations"], "Location", location_label)
    print("  1 Start or resume\n  2 Pause\n  3 Authorise again and resume\n  4 Change exit target")
    choice = input("Option: ").strip()
    if choice == "1":
        start_location(slot)
    elif choice == "2":
        pause_location(slot)
    elif choice == "3":
        pause_location(slot)
        with network.slot_lock(int(slot)):
            network.cli(int(slot), "auth", timeout=330)
        start_location(slot)
    elif choice == "4":
        was_active = systemctl("is-active", "--quiet", unit(slot), check=False).returncode == 0
        systemctl("stop", unit(slot))
        try:
            target = available_target(int(slot), auto_auth=True)
            state["locations"][slot].update(target)
            save_state(state)
        finally:
            if was_active:
                systemctl("start", unit(slot))


def verify(state):
    slots = [int(slot) for slot in state["locations"]]

    def check(slot):
        try:
            return network.probe(slot)
        except (subprocess.SubprocessError, ValueError, OSError):
            return None

    with ThreadPoolExecutor(max_workers=len(slots) + 1) as executor:
        values = list(executor.map(check, [None, *slots]))
    host, *exits = values
    print("VPS public IPv4:", host or "probe unavailable")
    for slot, address in zip(slots, exits):
        status = "probe unavailable or paused"
        if address:
            status = f"{address} (matches VPS IP)" if address == host else address
        print(f"  {slot} {location_label(state['locations'][str(slot)])}: {status}")
    return bool(host and exits and all(exits) and host not in exits)


def configure_https():
    systemctl("restart", "mvg-caddy.service")
    print("Caddy is managing HTTPS certificates automatically.")
    print("Picker: https://" + load_state()["endpoint"] + "/picker/")


def residential_only(state):
    """Migrate legacy hosting and city-specific exits without changing other slots."""
    for slot, location in state["locations"].items():
        if location.get("type") != IP_TYPE:
            pause_location(slot)
            location.update(type=IP_TYPE, city="")
            save_state(state)
            print(f"Location {slot} paused and changed to residential; choose a residential exit to resume.")
        elif location.get("city"):
            # Only restart slots that were genuinely using a city. Leave
            # working country-only tunnels uninterrupted, and paused ones paused.
            active = systemctl("is-active", "--quiet", unit(slot), check=False).returncode == 0
            if active:
                systemctl("stop", unit(slot))
            location["city"] = ""
            save_state(state)
            if active:
                systemctl("start", unit(slot))
            print(f"Location {slot} now uses country-only selection.")
    catalog = ROOT / "catalog.json"
    with locked(ROOT / "catalog.lock"):
        if catalog.exists():
            cache = json.loads(catalog.read_text())
            write_file(catalog, json.dumps({k: v for k, v in cache.items()
                                                          if k == IP_TYPE + "/"}))


def update_gateway():
    execute("/usr/local/bin/mvg-update")
    os.execv("/usr/local/bin/mvg", ["/usr/local/bin/mvg", "menu"])


def menu():
    setup_actions = (
        ("Restart automatic Caddy HTTPS", configure_https),
        ("Set up location picker", picker.setup),
    )
    device_actions = (
        ("New WireGuard device or show existing profile", new_device),
        ("Verify live exits", verify),
        ("Manage location", manage_location),
        ("Sync missing profiles", profiles.sync_profiles),
        ("Add location", add_location),
        ("Add client for fixed locations", add_client),
        ("Show WireGuard QR and Apple TV profile", show_profile),
    )
    maintenance_actions = (
        ("Set shared admin picker password", picker.set_password),
        ("Refresh location catalogue", picker.refresh),
        ("Update gateway", update_gateway),
    )
    actions = setup_actions + device_actions + maintenance_actions + (
        ("New Apple TV or fresh profile link", new_apple_tv),
        ("Create/reset device-only picker password", reset_device_password),
    )
    last_device_option = len(setup_actions) + len(device_actions)
    while True:
        print("\nMysterium VPN Gateway")
        for number, (label, _) in enumerate(actions, 1):
            if number == last_device_option + 1:
                print("\nMaintenance")
            if number == len(actions) - 1:
                print("\nApple TV")
            if number == len(actions):
                print("\nPicker access")
            print(f"  {number:2}  {label}")
        print("   0  Exit")
        option = input("Select: ").strip()
        if option == "0":
            return
        if option not in {str(number) for number in range(1, len(actions) + 1)}:
            continue
        number = int(option)
        _, action = actions[number - 1]
        try:
            if len(setup_actions) < number <= last_device_option or action in (new_apple_tv, reset_device_password):
                with locked(ROOT / "admin.lock"):
                    action(load_state())
            else:
                action()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Unable to complete option {option}. {error}", file=sys.stderr)


def new_device(state, apple_tv=False):
    device_name = name_prompt("Apple TV name: " if apple_tv else "Device name: ", ())
    number = next((number for number, name in state["clients"].items()
                   if name.casefold() == device_name.casefold()), None)
    number = number or next_id(state["clients"], range(2, 255))
    register_device(state, number, device_name, apple_tv=apple_tv)


def register_device(state, number, name, apple_tv=False):
    previous = picker.device_role(state, number)
    if apple_tv:
        # An existing Apple TV keeps its selected access; a new one uses a
        # unique password for the browser that controls it remotely.
        admin = previous == "admin"
    else:
        default_admin = previous == "admin"
        answer = input(f"Is this an admin device? [{'Y/n' if default_admin else 'y/N'}]: ").strip().lower()
        if answer not in ("", "y", "yes", "n", "no"):
            raise ValueError("Answer yes or no.")
        admin = answer in ("y", "yes") if answer else default_admin
    provision_device(state, number, name, apple_tv=apple_tv)
    password = picker.configure_device_access(state, number, admin, reset=previous is None)
    picker.print_url(state)
    if admin:
        print("Picker access: Admin. Use your existing shared admin password.")
    elif password:
        print(f"Device-only picker password for {state['clients'][number]} (shown once): {password}", flush=True)
        print("This password can only control this device. Keep it private.")
        if previous == "admin":
            print("If this user knows the shared admin password, change it on the VPS.")
    else:
        print("Device-only picker password unchanged. To reset it use helper option 14.")


def reset_device_password(state):
    slots = picker.paired_slots(state)
    choices = {owner: name for owner, name in state["clients"].items() if owner in slots}
    owner = choose(choices, "Picker device")
    if input(f"Create or reset the device-only password for {choices[owner]}? [y/N] ").strip().lower() != "y":
        return
    previous = picker.device_role(state, owner)
    password = picker.configure_device_access(state, owner, admin=False, reset=True)
    picker.print_url(state)
    print(f"Device-only picker password for {choices[owner]} (shown once): {password}", flush=True)
    print("Previous device sessions revoked; VPN profiles and connections are unchanged.")
    if previous == "admin":
        print("If this user knows the shared admin password, change it on the VPS.")


def new_apple_tv(state):
    new_device(state, apple_tv=True)


def provision_device(state, number, name, apple_tv=False):
    try:
        address = picker.settings()["address"]
    except FileNotFoundError as error:
        raise ValueError("Enable the location picker first with sudo mvg picker-setup.") from error
    slot = picker.paired_slots(state).get(number)
    if slot is None:
        slot = next_id(state["locations"], SLOTS)
        target = initial_device_target(int(slot))
        state["clients"].setdefault(number, name)
        state["locations"][slot] = {"name": "Mysterium", "owner": number,
                                     "picker_ipv4": address, **target}
        save_state(state)
    profiles.sync_profiles(state)
    directory = profiles.pair_dir(int(slot), int(number))
    if apple_tv:
        profile = directory / "apple.mobileconfig"
        print(f"Apple TV IKEv2 profile for {state['clients'][number]}: {profile}", flush=True)
        url = download.publish(profile, state["endpoint"])
        print(f"Apple TV HTTPS profile install link (valid for 10 minutes): {url}", flush=True)
        print("Install this profile on the Apple TV. An admin or its device-only password can select its location.")
    else:
        profile = directory / "wireguard.conf"
        print(f"WireGuard profile for {state['clients'][number]}: {profile}", flush=True)
        print_wireguard_qr(profile)
        print("Open the shared picker, choose a location, then turn on its WireGuard tunnel.")


def print_wireguard_qr(profile):
    # UTF-8 uses one column per module and combines two rows in one terminal line.
    config = profile.read_text().replace(", ", ",").replace(" = ", "=")
    execute("qrencode", "-t", "UTF8", "-l", "L", "-m", "1", data=config)


def main():
    parser = argparse.ArgumentParser(description="Mysterium VPN Gateway")
    parser.add_argument("command", nargs="?", default="menu",
                        choices=("menu", "init", "boot", "worker", "sync", "verify", "web-setup", "residential-only", "serve",
                                 "picker-setup", "picker-invite", "new-device", "new-device-appletv", "picker-admin", "picker-password", "picker-device-password", "picker-revoke", "picker-server", "picker-refresh"))
    parser.add_argument("values", nargs="*")
    arguments = parser.parse_args()
    command, values = arguments.command, arguments.values
    counts = {"init": 1, "worker": 1}
    if len(values) != counts.get(command, 0):
        parser.error(f"{command} expects {counts.get(command, 0)} arguments")
    if command == "serve":
        download.serve()
        return 0
    if os.geteuid() != 0:
        parser.error("Run this command with sudo.")
    os.umask(0o077)
    if command == "picker-server":
        picker.serve()
    elif command == "picker-refresh":
        picker.refresh()
    elif command == "picker-setup":
        picker.setup()
    elif command in ("picker-password", "picker-admin"):
        picker.set_password()
    elif command == "picker-revoke":
        if input("Sign out every picker browser? [y/N] ").strip().lower() == "y":
            picker.revoke()
            print("All browser sessions revoked. VPN profiles and connections are unchanged.")
    elif command in ("new-device", "new-device-appletv", "picker-invite", "picker-device-password"):
        with locked(ROOT / "admin.lock"):
            state = load_state()
            if command == "new-device":
                new_device(state)
            elif command == "new-device-appletv":
                new_apple_tv(state)
            elif command == "picker-device-password":
                reset_device_password(state)
            else:
                number = choose(state["clients"], "Client")
                register_device(state, number, state["clients"][number])
    elif command == "menu":
        menu()
    elif command == "worker":
        slot = int(values[0])
        if slot not in SLOTS:
            parser.error("Location must be 1 through 10.")
        network.worker(slot)
    elif command == "web-setup":
        from . import web
        web.configure(load_state()["endpoint"])
    elif command == "residential-only":
        with locked(ROOT / "admin.lock"):
            residential_only(load_state())
    else:
        with locked(ROOT / "admin.lock"):
            if command == "init":
                initialize(values[0])
            elif command == "boot":
                profiles.init_keys(load_state()["endpoint"])
                network.setup_host()
                profiles.sync_profiles(load_state())
            elif command == "sync":
                profiles.sync_profiles(load_state())
            elif command == "verify":
                return 0 if verify(load_state()) else 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
