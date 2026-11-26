"""Read-only Jamf Pro client (Jamf Pro API, OAuth client credentials)."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime, timedelta

import httpx

from .http import DEFAULT_TIMEOUT, send

PAGE_SIZE = 100
INVENTORY_SECTIONS = ["GENERAL", "HARDWARE", "OPERATING_SYSTEM", "USER_AND_LOCATION"]
STALE_CHECK_IN_DAYS = 30


class JamfClient:
    def __init__(self, url: str, client_id: str, client_secret: str, http: httpx.Client | None = None):
        self.base_url = url.rstrip("/")
        self._client_id = client_id
        self._client_secret = client_secret
        self._http = http or httpx.Client(base_url=self.base_url, timeout=DEFAULT_TIMEOUT)
        self._token: str | None = None
        self._token_expires = 0.0

    def _headers(self) -> dict:
        """Get (and cache) a short-lived bearer token from an API client with read-only roles."""
        if not self._token or time.time() > self._token_expires - 60:
            response = send(
                self._http,
                "POST",
                "/api/oauth/token",
                data={
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "grant_type": "client_credentials",
                },
            )
            body = response.json()
            self._token = body["access_token"]
            self._token_expires = time.time() + int(body.get("expires_in", 300))
        return {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}

    def _get(self, path: str, params: list[tuple[str, str]]) -> dict:
        return send(self._http, "GET", path, params=params, headers=self._headers()).json()

    def _inventory(self, sections: list[str], rsql: str | None = None, max_items: int = 10000):
        """Page through /api/v1/computers-inventory."""
        results: list[dict] = []
        page = 0
        while len(results) < max_items:
            params = [("section", s) for s in sections]
            params += [("page", str(page)), ("page-size", str(PAGE_SIZE))]
            if rsql:
                params.append(("filter", rsql))
            body = self._get("/api/v1/computers-inventory", params)
            batch = body.get("results", [])
            results.extend(batch)
            if not batch or len(results) >= body.get("totalCount", 0):
                break
            page += 1
        return results[:max_items]

    def find_computers(self, query: str, limit: int = 20) -> list[dict]:
        """Match computer name, serial number, username or email (wildcard search)."""
        term = sanitize_rsql(query)
        if not term:
            return []
        fields = [
            "general.name",
            "hardware.serialNumber",
            "userAndLocation.username",
            "userAndLocation.email",
        ]
        rsql = ",".join(f'{field}=="*{term}*"' for field in fields)  # "," means OR in RSQL
        return [summarize_computer(c) for c in self._inventory(INVENTORY_SECTIONS, rsql, limit)]

    def computers_for_email(self, email: str) -> list[dict]:
        term = sanitize_rsql(email)
        if not term:
            return []
        computers = self._inventory(INVENTORY_SECTIONS, f'userAndLocation.email=="{term}"', 50)
        return [summarize_computer(c) for c in computers]

    def computer_security(self, computer_id: str, now: datetime | None = None) -> dict:
        if not computer_id.isdigit():
            raise ValueError("computer_id must be the numeric Jamf computer ID")
        # The detail endpoint returns every inventory section for one computer.
        computer = self._get(f"/api/v1/computers-inventory-detail/{computer_id}", [])
        return security_report(computer, now or datetime.now(UTC))

    def stale_computers(self, days: int, now: datetime | None = None) -> list[dict]:
        """Computers that have not checked in to Jamf for `days` days."""
        cutoff = (now or datetime.now(UTC)) - timedelta(days=days)
        stale = []
        for computer in self._inventory(["GENERAL", "USER_AND_LOCATION", "HARDWARE"]):
            last = (computer.get("general") or {}).get("lastContactTime")
            if not last or parse_time(last) < cutoff:
                stale.append(summarize_computer(computer))
        stale.sort(key=lambda c: c["last_check_in"] or "")
        return stale


def sanitize_rsql(value: str) -> str:
    """Strip RSQL operators so user input can't change the meaning of the filter."""
    return re.sub(r"[^A-Za-z0-9@._+\- ]", "", value).strip()[:100]


def summarize_computer(computer: dict) -> dict:
    general = computer.get("general") or {}
    hardware = computer.get("hardware") or {}
    os_info = computer.get("operatingSystem") or {}
    user = computer.get("userAndLocation") or {}
    return {
        "id": computer.get("id"),
        "name": general.get("name"),
        "serial": hardware.get("serialNumber"),
        "model": hardware.get("model"),
        "os_version": os_info.get("version"),
        "user": user.get("username"),
        "email": user.get("email"),
        "last_check_in": general.get("lastContactTime"),
    }


def security_report(computer: dict, now: datetime) -> dict:
    """Summarize security posture and list concrete issues an admin should look at."""
    security = computer.get("security") or {}
    encryption = (computer.get("diskEncryption") or {}).get("bootPartitionEncryptionDetails") or {}
    summary = summarize_computer(computer)
    posture = {
        "filevault": encryption.get("partitionFileVault2State"),
        "sip": security.get("sipStatus"),
        "gatekeeper": security.get("gatekeeperStatus"),
        "firewall_enabled": security.get("firewallEnabled"),
        "activation_lock": security.get("activationLockEnabled"),
    }
    issues = []
    if posture["filevault"] and posture["filevault"] != "ENCRYPTED":
        issues.append(f"Disk not encrypted (FileVault state: {posture['filevault']})")
    if posture["sip"] == "DISABLED":
        issues.append("System Integrity Protection is disabled")
    if posture["firewall_enabled"] is False:
        issues.append("Firewall is off")
    if posture["gatekeeper"] == "DISABLED":
        issues.append("Gatekeeper is off")
    last = summary["last_check_in"]
    if not last or parse_time(last) < now - timedelta(days=STALE_CHECK_IN_DAYS):
        issues.append(f"No check-in for more than {STALE_CHECK_IN_DAYS} days")
    return {"computer": summary, "posture": posture, "issues": issues}


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
