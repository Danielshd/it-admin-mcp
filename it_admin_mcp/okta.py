"""Read-only Okta client (Users, Groups, Apps and System Log APIs)."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import httpx

from .http import DEFAULT_TIMEOUT, next_link, send

PAGE_SIZE = 200
MAX_ITEMS = 5000  # upper bound for one list call, so a huge tenant can't exhaust memory


class OktaClient:
    def __init__(self, org_url: str, api_token: str, http: httpx.Client | None = None):
        self.base_url = org_url.rstrip("/")
        self._http = http or httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"SSWS {api_token}", "Accept": "application/json"},
            timeout=DEFAULT_TIMEOUT,
        )

    def _get(self, path: str, params: dict | None = None):
        return send(self._http, "GET", path, params=params).json()

    def _get_all(self, path: str, params: dict | None = None, max_items: int = MAX_ITEMS) -> list:
        """GET every page of a list endpoint by following Okta's Link headers."""
        items: list = []
        url: str | None = path
        while url and len(items) < max_items:
            response = send(self._http, "GET", url, params=params)
            page = response.json()
            if not page:  # an empty page means there is nothing more, whatever the Link header says
                break
            items.extend(page)
            url = next_link(response, self.base_url)
            params = None  # the next link already carries the query string
        return items[:max_items]

    # --- users -----------------------------------------------------------------------

    def find_users(self, query: str, limit: int = 10) -> list[dict]:
        """Match first name, last name or email by prefix."""
        users = self._get("/api/v1/users", {"q": query, "limit": limit})
        return [summarize_user(u) for u in users]

    def get_user(self, login_or_id: str) -> dict:
        if not login_or_id.strip(" ."):
            raise ValueError("A login, email or Okta user ID is required")
        return summarize_user(self._get(f"/api/v1/users/{quote(login_or_id.strip(), safe='@.')}"))

    def user_groups(self, user_id: str) -> list[dict]:
        groups = self._get_all(f"/api/v1/users/{user_id}/groups")
        return [{"id": g["id"], "name": g["profile"]["name"], "type": g.get("type")} for g in groups]

    def user_apps(self, user_id: str) -> list[dict]:
        apps = self._get_all("/api/v1/apps", {"filter": f'user.id eq "{user_id}"'})
        return [{"id": a["id"], "label": a.get("label"), "status": a.get("status")} for a in apps]

    def inactive_users(self, days: int, now: datetime | None = None) -> list[dict]:
        """ACTIVE users who have not signed in for `days` days (or never signed in)."""
        cutoff = (now or datetime.now(UTC)) - timedelta(days=days)
        users = self._get_all("/api/v1/users", {"search": 'status eq "ACTIVE"', "limit": PAGE_SIZE})
        stale = [u for u in users if not u.get("lastLogin") or parse_time(u["lastLogin"]) < cutoff]
        stale.sort(key=lambda u: u.get("lastLogin") or "")
        return [summarize_user(u) for u in stale]

    # --- groups ----------------------------------------------------------------------

    def group_members(self, group_name: str) -> dict:
        candidates = self._get("/api/v1/groups", {"q": group_name, "limit": 20})
        exact = [g for g in candidates if g["profile"]["name"].lower() == group_name.lower()]
        if not exact:
            return {
                "error": f"No group named '{group_name}'",
                "similar_groups": [g["profile"]["name"] for g in candidates],
            }
        group = exact[0]
        members = self._get_all(f"/api/v1/groups/{group['id']}/users", {"limit": PAGE_SIZE})
        return {
            "group": {"id": group["id"], "name": group["profile"]["name"]},
            "member_count": len(members),
            "members": [summarize_user(u) for u in members],
        }

    # --- system log ------------------------------------------------------------------

    def failed_logins(self, hours: int, limit: int, now: datetime | None = None) -> dict:
        """Failed sign-ins in the last `hours`, grouped by user (useful to spot password spray)."""
        until = now or datetime.now(UTC)
        since = until - timedelta(hours=hours)
        events = self._get_all(
            "/api/v1/logs",
            {
                "since": iso(since),
                "until": iso(until),  # a bounded window, so pagination ends
                "filter": 'eventType eq "user.session.start" and outcome.result eq "FAILURE"',
                "sortOrder": "DESCENDING",
                "limit": 1000,
            },
        )
        by_user = Counter((e.get("actor") or {}).get("alternateId", "unknown") for e in events)
        by_ip = Counter((e.get("client") or {}).get("ipAddress", "unknown") for e in events)
        return {
            "window_hours": hours,
            "total_failures": len(events),
            "truncated": len(events) >= MAX_ITEMS,  # counts are a lower bound if True
            "distinct_users": len(by_user),
            "distinct_ips": len(by_ip),
            "top_users": [{"user": u, "failures": n} for u, n in by_user.most_common(10)],
            "top_ips": [{"ip": ip, "failures": n} for ip, n in by_ip.most_common(10)],
            "events": [summarize_event(e) for e in events[:limit]],
        }


def summarize_user(user: dict) -> dict:
    """Keep only the fields an IT admin needs (data minimization: no phone numbers etc.)."""
    profile = user.get("profile", {})
    return {
        "id": user.get("id"),
        "login": profile.get("login"),
        "email": profile.get("email"),
        "name": " ".join(p for p in (profile.get("firstName"), profile.get("lastName")) if p),
        "status": user.get("status"),
        "title": profile.get("title"),
        "department": profile.get("department"),
        "manager": profile.get("manager"),
        "created": user.get("created"),
        "last_login": user.get("lastLogin"),
        "password_changed": user.get("passwordChanged"),
    }


def summarize_event(event: dict) -> dict:
    client = event.get("client") or {}
    geo = client.get("geographicalContext") or {}
    return {
        "time": event.get("published"),
        "user": (event.get("actor") or {}).get("alternateId"),
        "ip": client.get("ipAddress"),
        "country": geo.get("country"),
        "reason": (event.get("outcome") or {}).get("reason"),
    }


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")
