"""Read-only RouterOS REST client for NetDoctor 360.
Uses the nd_reader account (read-only group). It never writes to the router."""
import os
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")


class RouterOSError(Exception):
    """Raised when the router is unreachable or returns an error."""


class RouterOSClient:
    def __init__(self, host=None, user=None, password=None, timeout=8):
        self.host = host or os.environ["ROUTER_HOST"]
        self.auth = (user or os.environ["ROUTER_USER_READ"],
                     password or os.environ["ROUTER_PASS_READ"])
        self.timeout = timeout
        self.base = f"http://{self.host}/rest"

    def _get(self, path):
        try:
            r = requests.get(f"{self.base}/{path}", auth=self.auth, timeout=self.timeout)
        except requests.RequestException as exc:
            raise RouterOSError(f"router unreachable: {exc}") from exc
        if r.status_code != 200:
            raise RouterOSError(f"HTTP {r.status_code} on /{path}: {r.text[:200]}")
        return r.json()

    def system_resource(self):
        return self._get("system/resource")

    def interfaces(self):
        return self._get("interface")

    def addresses(self):
        return self._get("ip/address")

    def firewall_rules(self):
        return self._get("ip/firewall/filter")

    def services(self):
        return self._get("ip/service")
