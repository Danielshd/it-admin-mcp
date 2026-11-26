"""MCP server: exposes the read-only tools to any MCP-compatible AI assistant."""

from __future__ import annotations

import logging
import sys
from functools import cache

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import tools
from .config import Clients, Settings

# Every tool only reads data. The annotation tells MCP clients it is safe to call.
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)

mcp = FastMCP(
    "it-admin",
    instructions=(
        "Read-only IT admin lookups across Okta (identity), Jamf Pro (Mac devices) and "
        "Freshservice (helpdesk). Start with user_360 when asked about a person."
    ),
)


@cache
def clients() -> Clients:
    return Clients(Settings.from_env())


@mcp.tool(annotations=READ_ONLY)
def user_360(email: str) -> dict:
    """Everything about one person: Okta profile and groups, their Jamf computers and
    open Freshservice tickets. Use this first for 'what's going on with <person>?'."""
    return tools.safe(lambda: tools.user_360(clients(), email))


@mcp.tool(annotations=READ_ONLY)
def okta_find_user(query: str, limit: int = 10) -> dict:
    """Search Okta users by first name, last name or email prefix."""
    return tools.safe(lambda: tools.okta_find_user(clients(), query, limit))


@mcp.tool(annotations=READ_ONLY)
def okta_user_access(login: str) -> dict:
    """Show an Okta user's profile, the groups they are in and the apps assigned to them."""
    return tools.safe(lambda: tools.okta_user_access(clients(), login))


@mcp.tool(annotations=READ_ONLY)
def okta_failed_logins(hours: int = 24, limit: int = 50) -> dict:
    """Failed Okta sign-ins in the last N hours (max 168), with top users and top IPs.
    Many users failing from many IPs can indicate password spraying."""
    return tools.safe(lambda: tools.okta_failed_logins(clients(), hours, limit))


@mcp.tool(annotations=READ_ONLY)
def okta_inactive_users(days: int = 90) -> dict:
    """Active Okta users who have not signed in for N days (or never). Offboarding candidates."""
    return tools.safe(lambda: tools.okta_inactive_users(clients(), days))


@mcp.tool(annotations=READ_ONLY)
def okta_group_members(group_name: str) -> dict:
    """List the members of an Okta group by its exact name."""
    return tools.safe(lambda: tools.okta_group_members(clients(), group_name))


@mcp.tool(annotations=READ_ONLY)
def jamf_find_computer(query: str, limit: int = 20) -> dict:
    """Find Jamf computers by name, serial number, username or email."""
    return tools.safe(lambda: tools.jamf_find_computer(clients(), query, limit))


@mcp.tool(annotations=READ_ONLY)
def jamf_computer_security(computer_id: str) -> dict:
    """Security posture of one Jamf computer (FileVault, SIP, firewall, Gatekeeper,
    last check-in) and a list of issues to fix."""
    return tools.safe(lambda: tools.jamf_computer_security(clients(), computer_id))


@mcp.tool(annotations=READ_ONLY)
def jamf_stale_computers(days: int = 30) -> dict:
    """Computers that have not checked in to Jamf for N days (lost, broken or unused)."""
    return tools.safe(lambda: tools.jamf_stale_computers(clients(), days))


@mcp.tool(annotations=READ_ONLY)
def freshservice_user_tickets(email: str, limit: int = 10, days: int = 90) -> dict:
    """Recent Freshservice tickets requested by this email, newest first."""
    return tools.safe(lambda: tools.freshservice_user_tickets(clients(), email, limit, days))


@mcp.tool(annotations=READ_ONLY)
def freshservice_get_ticket(ticket_id: int) -> dict:
    """Details of one Freshservice ticket, including its description."""
    return tools.safe(lambda: tools.freshservice_get_ticket(clients(), ticket_id))


def main() -> None:
    # stdout carries the MCP protocol, so all logging must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)
    # httpx logs every URL at INFO, and URLs contain searched emails: keep that out of logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    mcp.run()


if __name__ == "__main__":
    main()
