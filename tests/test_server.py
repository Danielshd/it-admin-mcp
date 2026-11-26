import asyncio
import json

import pytest

from it_admin_mcp import server

EXPECTED_TOOLS = {
    "user_360",
    "okta_find_user",
    "okta_user_access",
    "okta_failed_logins",
    "okta_inactive_users",
    "okta_group_members",
    "jamf_find_computer",
    "jamf_computer_security",
    "jamf_stale_computers",
    "freshservice_user_tickets",
    "freshservice_get_ticket",
}


@pytest.fixture(autouse=True)
def no_credentials(monkeypatch):
    for name in ("OKTA_ORG_URL", "OKTA_API_TOKEN", "JAMF_URL", "FRESHSERVICE_DOMAIN"):
        monkeypatch.delenv(name, raising=False)
    server.clients.cache_clear()
    yield
    server.clients.cache_clear()


def test_all_tools_are_registered_and_marked_read_only():
    listed = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in listed} == EXPECTED_TOOLS
    for tool in listed:
        assert tool.annotations.readOnlyHint is True
        assert tool.annotations.destructiveHint is False
        assert tool.description  # the assistant relies on this text to pick a tool


def test_calling_a_tool_without_credentials_returns_an_error_not_a_crash():
    result = asyncio.run(server.mcp.call_tool("okta_find_user", {"query": "dana"}))
    content = result[0] if isinstance(result, tuple) else result
    payload = json.loads(content[0].text)
    assert "not configured" in payload["error"]
