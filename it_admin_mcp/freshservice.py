"""Read-only Freshservice client (API v2)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx

from .http import DEFAULT_TIMEOUT, send

STATUS = {2: "Open", 3: "Pending", 4: "Resolved", 5: "Closed"}
PRIORITY = {1: "Low", 2: "Medium", 3: "High", 4: "Urgent"}
CLOSED_STATUSES = {"Resolved", "Closed"}  # anything else (including custom statuses) is still open
DESCRIPTION_LIMIT = 1000


class FreshserviceClient:
    def __init__(self, domain: str, api_key: str, http: httpx.Client | None = None):
        domain = domain.removeprefix("https://").removeprefix("http://").rstrip("/")
        self.base_url = f"https://{domain}"
        self._http = http or httpx.Client(
            base_url=self.base_url,
            auth=(api_key, "X"),  # Freshservice uses the API key as the basic-auth username
            headers={"Accept": "application/json"},
            timeout=DEFAULT_TIMEOUT,
        )

    def _get(self, path: str, params: dict | None = None) -> dict:
        return send(self._http, "GET", path, params=params).json()

    def user_tickets(
        self, email: str, limit: int = 10, days: int = 90, now: datetime | None = None
    ) -> list[dict]:
        """Most recent tickets requested by this email, newest first."""
        since = (now or datetime.now(UTC)) - timedelta(days=days)
        body = self._get(
            "/api/v2/tickets",
            {
                "email": email,
                "updated_since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "order_type": "desc",
                "per_page": min(limit, 100),
            },
        )
        return [summarize_ticket(t) for t in body.get("tickets", [])[:limit]]

    def get_ticket(self, ticket_id: int) -> dict:
        ticket = self._get(f"/api/v2/tickets/{int(ticket_id)}")["ticket"]
        details = summarize_ticket(ticket)
        details["description"] = (ticket.get("description_text") or "")[:DESCRIPTION_LIMIT]
        return details


def summarize_ticket(ticket: dict) -> dict:
    return {
        "id": ticket.get("id"),
        "subject": ticket.get("subject"),
        "status": STATUS.get(ticket.get("status"), ticket.get("status")),
        "priority": PRIORITY.get(ticket.get("priority"), ticket.get("priority")),
        "type": ticket.get("type"),
        "created_at": ticket.get("created_at"),
        "updated_at": ticket.get("updated_at"),
        "due_by": ticket.get("due_by"),
    }
