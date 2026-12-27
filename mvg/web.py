"""Caddy is the only public web listener; use a public ACME IP certificate."""
import ipaddress
from pathlib import Path
from .common import APP, execute, validate_endpoint, write_file
from .download import PORT

CONFIG = Path("/etc/mysterium-gateway/Caddyfile")


def caddyfile(endpoint):
    endpoint = validate_endpoint(endpoint)
    try:
        address = ipaddress.IPv4Address(endpoint)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError("A publicly routable IPv4 address is required for Caddy HTTPS.")
    # Set default SNI for IP clients that omit it. Explicit ACME overrides
    # Caddy's normal local-CA policy for IP literals; never fall back to local TLS.
    profile = "            profile shortlived\n" if address else ""
    return f"""{{
    admin off
    default_sni {endpoint}
    log {{
        exclude http.log.error
    }}
}}
https://{endpoint} {{
    tls {{
        issuer acme {{
            dir https://acme-v02.api.letsencrypt.org/directory
{profile}        }}
    }}
    redir / /picker/ 302
    reverse_proxy 127.0.0.1:{PORT}
}}
"""


def configure(endpoint):
    data = caddyfile(endpoint)
    CONFIG.parent.mkdir(mode=0o755, exist_ok=True, parents=True)
    CONFIG.parent.chmod(0o755)  # Root installer uses umask 077; Caddy must traverse this directory.
    # Validate configuration before replacing the active file.
    candidate = CONFIG.with_name("Caddyfile.new")
    write_file(candidate, data, 0o644)
    try:
        execute(str(APP / "vendor" / "caddy"), "validate", "--adapter", "caddyfile", "--config", str(candidate))
        write_file(CONFIG, data, 0o644)
    finally:
        candidate.unlink(missing_ok=True)
