"""Firewall inventory for the MCP server.

Loaded from a YAML file (path in FGT_MCP_INVENTORY, default ./fortigate-inventory.yaml):

    firewalls:
      dc-fw1:
        host: 10.0.0.1
        port: 443                 # optional
        vdom: root                # optional, default root
        token_env: FGT_TOKEN_DC_FW1   # name of the env var holding the REST API token
        verify_tls: true          # optional, default true
        ca_bundle: /etc/ssl/fgt-ca.pem  # optional

API tokens are never read from the file itself: only the name of an environment variable is stored there, so the
inventory can be committed or shared without leaking credentials.

The variable is looked up in the process environment first, then in a dotenv file: FGT_MCP_ENV_FILE, or `.env` next
to the inventory file. That file is re-read on every lookup, so a new or rotated token takes effect without restarting
the server. It must not be readable by group or others (chmod 600); otherwise it is ignored with an error. Lines are
KEY=VALUE, optionally prefixed with `export `, with optional single or double quotes; `#` starts a comment line.
"""
from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..fortigate.client import ClientConfig, FortiGateClient

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
# upper-case environment variable names only: a pasted API token (mixed case) fails this and is never echoed back
ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
DEFAULT_PATH = "fortigate-inventory.yaml"


class InventoryError(ValueError):
    pass


def inventory_path() -> Path:
    return Path(os.environ.get("FGT_MCP_INVENTORY") or DEFAULT_PATH).expanduser()


def env_file_path() -> Path:
    explicit = os.environ.get("FGT_MCP_ENV_FILE")
    return Path(explicit).expanduser() if explicit else inventory_path().parent / ".env"


def parse_env_file(text: str) -> dict[str, str]:
    """Minimal dotenv parser: no interpolation, no multi-line values. Malformed lines are skipped (never echoed)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not ENV_NAME_RE.match(key):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        out[key] = value
    return out


def read_env_file(path: Path | None = None) -> dict[str, str]:
    p = path or env_file_path()
    if not p.is_file():
        return {}
    if os.name == "posix" and p.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise InventoryError(f"{p} holds API tokens but is readable by other users; run: chmod 600 {p}")
    return parse_env_file(p.read_text())


def lookup_secret(name: str) -> str:
    """Value of environment variable `name`, falling back to the dotenv file. Empty string when unset."""
    value = os.environ.get(name, "").strip()
    return value or read_env_file().get(name, "").strip()


@dataclass(frozen=True)
class FirewallEntry:
    name: str
    host: str
    token_env: str
    port: int = 443
    vdom: str = "root"
    verify_tls: bool = True
    ca_bundle: str | None = None

    def public(self) -> dict:
        """Description safe to return to the MCP client (no token, no token env var value)."""
        return {"name": self.name, "host": self.host, "port": self.port, "vdom": self.vdom,
                "verify_tls": self.verify_tls, "token_configured": self._token_configured()}

    def _token_configured(self) -> bool:
        try:
            return bool(lookup_secret(self.token_env))
        except InventoryError:
            return False

    def client(self, vdom: str | None = None) -> FortiGateClient:
        token = lookup_secret(self.token_env)
        if not token:
            raise InventoryError(f"firewall '{self.name}': {self.token_env} is not set in the environment or in "
                                 f"{env_file_path()}")
        return FortiGateClient(ClientConfig(host=self.host, token=token, port=self.port, vdom=vdom or self.vdom,
                                            verify_tls=self.verify_tls, ca_bundle=self.ca_bundle))


def parse_inventory(data: object) -> dict[str, FirewallEntry]:
    if not isinstance(data, dict) or not isinstance(data.get("firewalls"), dict) or not data["firewalls"]:
        raise InventoryError("inventory must contain a non-empty 'firewalls' mapping")
    out: dict[str, FirewallEntry] = {}
    for name, cfg in data["firewalls"].items():
        name = str(name)
        if not NAME_RE.match(name):
            raise InventoryError(f"invalid firewall name '{name}'")
        if not isinstance(cfg, dict):
            raise InventoryError(f"firewall '{name}': entry must be a mapping")
        if "token" in cfg:
            raise InventoryError(f"firewall '{name}': put the API token in an environment variable and reference it "
                                 "with token_env, not in the inventory file")
        unknown = set(cfg) - {"host", "port", "vdom", "token_env", "verify_tls", "ca_bundle"}
        if unknown:
            raise InventoryError(f"firewall '{name}': unknown keys {sorted(unknown)}")
        host, token_env = str(cfg.get("host") or "").strip(), str(cfg.get("token_env") or "").strip()
        if not host:
            raise InventoryError(f"firewall '{name}': host is required")
        if not token_env:
            raise InventoryError(f"firewall '{name}': token_env is required")
        if not ENV_NAME_RE.match(token_env):
            raise InventoryError(f"firewall '{name}': token_env must be the NAME of an environment variable "
                                 "(upper case, e.g. FGT_TOKEN_DC_FW1), not the token itself; value not shown")
        verify = cfg.get("verify_tls", True)
        if not isinstance(verify, bool):
            raise InventoryError(f"firewall '{name}': verify_tls must be true or false")
        try:
            port = int(cfg.get("port", 443))
        except (TypeError, ValueError):
            raise InventoryError(f"firewall '{name}': port must be an integer") from None
        if not 0 < port < 65536:
            raise InventoryError(f"firewall '{name}': port out of range")
        out[name] = FirewallEntry(name=name, host=host, token_env=token_env, port=port,
                                  vdom=str(cfg.get("vdom") or "root"), verify_tls=verify,
                                  ca_bundle=str(cfg["ca_bundle"]) if cfg.get("ca_bundle") else None)
    return out


def load_inventory(path: str | None = None) -> dict[str, FirewallEntry]:
    p = Path(path).expanduser() if path else inventory_path()
    if not p.is_file():
        raise InventoryError(f"inventory file not found: {p} (set FGT_MCP_INVENTORY)")
    try:
        data = yaml.safe_load(p.read_text())
    except yaml.YAMLError as e:
        raise InventoryError(f"inventory file {p} is not valid YAML: {e}") from e
    return parse_inventory(data)
