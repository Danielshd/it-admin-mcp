"""The tool logic, kept as plain functions so it is easy to test without an MCP client."""

from __future__ import annotations

from collections.abc import Callable

import httpx

from .config import Clients, NotConfigured
from .freshservice import CLOSED_STATUSES
from .http import ApiError

MAX_LIST = 200  # never return thousands of rows into an assistant's context

EXPECTED_ERRORS = (NotConfigured, ApiError, ValueError, httpx.HTTPError)


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(int(value), high))


def safe(call: Callable[[], dict]) -> dict:
    """Run a tool and turn expected failures into a readable error instead of a crash."""
    try:
        return call()
    except EXPECTED_ERRORS as exc:
        message = str(exc)
        if isinstance(exc, httpx.HTTPError):  # network errors: the type says most (e.g. ConnectTimeout)
            message = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
        return {"error": message}


def capped(items: list, key: str) -> dict:
    return {"count": len(items), key: items[:MAX_LIST], "truncated": len(items) > MAX_LIST}


# --- Okta ----------------------------------------------------------------------------


def okta_find_user(clients: Clients, query: str, limit: int = 10) -> dict:
    return {"users": clients.okta.find_users(query, clamp(limit, 1, 50))}


def okta_user_access(clients: Clients, login: str) -> dict:
    okta = clients.okta
    user = okta.get_user(login)
    return {
        "user": user,
        **capped(okta.user_groups(user["id"]), "groups"),
        "apps": okta.user_apps(user["id"])[:MAX_LIST],
    }


def okta_failed_logins(clients: Clients, hours: int = 24, limit: int = 50) -> dict:
    return clients.okta.failed_logins(clamp(hours, 1, 168), clamp(limit, 1, 200))


def okta_inactive_users(clients: Clients, days: int = 90) -> dict:
    days = clamp(days, 1, 3650)
    return {"days": days, **capped(clients.okta.inactive_users(days), "users")}


def okta_group_members(clients: Clients, group_name: str) -> dict:
    result = clients.okta.group_members(group_name)
    if "members" in result:
        result["members"] = result["members"][:MAX_LIST]
        result["truncated"] = result["member_count"] > MAX_LIST
    return result


# --- Jamf ----------------------------------------------------------------------------


def jamf_find_computer(clients: Clients, query: str, limit: int = 20) -> dict:
    return {"computers": clients.jamf.find_computers(query, clamp(limit, 1, 100))}


def jamf_computer_security(clients: Clients, computer_id: str) -> dict:
    return clients.jamf.computer_security(str(computer_id))


def jamf_stale_computers(clients: Clients, days: int = 30) -> dict:
    days = clamp(days, 1, 3650)
    return {"days": days, **capped(clients.jamf.stale_computers(days), "computers")}


# --- Freshservice --------------------------------------------------------------------


def freshservice_user_tickets(clients: Clients, email: str, limit: int = 10, days: int = 90) -> dict:
    tickets = clients.freshservice.user_tickets(email, clamp(limit, 1, 100), clamp(days, 1, 365))
    return {"tickets": tickets}


def freshservice_get_ticket(clients: Clients, ticket_id: int) -> dict:
    return clients.freshservice.get_ticket(int(ticket_id))


# --- Cross-system --------------------------------------------------------------------


def user_360(clients: Clients, email: str) -> dict:
    """One view of a person: identity, access, devices and open tickets.

    Each system is queried on its own, so one system being down or not configured
    still returns the others (with an "error" for the failed part).
    """

    def identity() -> dict:
        okta = clients.okta
        user = okta.get_user(email)
        groups = okta.user_groups(user["id"])
        return {"user": user, "group_count": len(groups), "groups": [g["name"] for g in groups][:MAX_LIST]}

    def devices() -> dict:
        return {"computers": clients.jamf.computers_for_email(email)}

    def tickets() -> dict:
        recent = clients.freshservice.user_tickets(email, limit=50)
        still_open = [t for t in recent if t["status"] not in CLOSED_STATUSES]
        return {"open": still_open, "recent_count": len(recent)}

    return {
        "email": email,
        "okta": safe(identity),
        "jamf": safe(devices),
        "freshservice": safe(tickets),
    }
