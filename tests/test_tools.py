import httpx
import pytest
import respx

from it_admin_mcp import tools
from it_admin_mcp.config import Clients, NotConfigured, Settings

OKTA = "https://example.okta.com"
FRESH = "https://example.freshservice.com"


def test_unconfigured_system_returns_a_readable_error():
    result = tools.safe(lambda: tools.okta_find_user(Clients(Settings()), "dana"))
    assert result == {"error": "Okta is not configured: set OKTA_ORG_URL and OKTA_API_TOKEN"}


def test_plain_http_urls_are_rejected():
    clients = Clients(Settings(okta_org_url="http://example.okta.com", okta_api_token="t"))
    with pytest.raises(NotConfigured, match="https"):
        _ = clients.okta


def test_settings_read_from_environment():
    settings = Settings.from_env({"OKTA_ORG_URL": OKTA, "OKTA_API_TOKEN": "t", "JAMF_URL": ""})
    assert settings.okta_org_url == OKTA
    assert settings.jamf_url is None  # empty strings count as "not set"


def test_clamp_keeps_values_in_range():
    assert tools.clamp(0, 1, 50) == 1
    assert tools.clamp(500, 1, 50) == 50


@respx.mock
def test_user_360_returns_partial_results_when_a_system_fails():
    clients = Clients(
        Settings(
            okta_org_url=OKTA,
            okta_api_token="t",
            freshservice_domain="example.freshservice.com",
            freshservice_api_key="k",
        )
    )
    respx.get(f"{OKTA}/api/v1/users/dana@example.com").mock(
        return_value=httpx.Response(
            200, json={"id": "00u1", "status": "ACTIVE", "profile": {"login": "dana@example.com"}}
        )
    )
    respx.get(f"{OKTA}/api/v1/users/00u1/groups").mock(
        return_value=httpx.Response(200, json=[{"id": "00g1", "profile": {"name": "Everyone"}}])
    )
    respx.get(f"{FRESH}/api/v2/tickets").mock(return_value=httpx.Response(500))

    result = tools.user_360(clients, "dana@example.com")

    assert result["okta"]["groups"] == ["Everyone"]
    assert "Jamf is not configured" in result["jamf"]["error"]
    assert "HTTP 500" in result["freshservice"]["error"]


@respx.mock
def test_user_360_keeps_open_and_custom_status_tickets():
    clients = Clients(Settings(freshservice_domain="example.freshservice.com", freshservice_api_key="k"))
    respx.get(f"{FRESH}/api/v2/tickets").mock(
        return_value=httpx.Response(
            200,
            json={
                "tickets": [
                    {"id": 1, "status": 2},
                    {"id": 2, "status": 5},
                    {"id": 3, "status": 3},
                    {"id": 4, "status": 4},
                    {"id": 5, "status": 7},  # a custom status such as "Waiting on vendor"
                ]
            },
        )
    )
    tickets = tools.user_360(clients, "dana@example.com")["freshservice"]
    assert [t["id"] for t in tickets["open"]] == [1, 3, 5]
    assert tickets["recent_count"] == 5


def test_long_lists_are_capped():
    result = tools.capped(list(range(250)), "users")
    assert result["count"] == 250
    assert len(result["users"]) == tools.MAX_LIST
    assert result["truncated"] is True


def test_errors_without_a_message_still_say_what_happened():
    def timeout():
        raise httpx.ConnectTimeout("")

    assert tools.safe(timeout) == {"error": "ConnectTimeout"}


@respx.mock
def test_okta_user_access_caps_long_group_lists():
    clients = Clients(Settings(okta_org_url=OKTA, okta_api_token="t"))
    respx.get(f"{OKTA}/api/v1/users/dana@example.com").mock(
        return_value=httpx.Response(200, json={"id": "00u1", "profile": {}})
    )
    groups = [{"id": f"00g{i}", "profile": {"name": f"G{i}"}} for i in range(250)]
    respx.get(f"{OKTA}/api/v1/users/00u1/groups").mock(return_value=httpx.Response(200, json=groups))
    respx.get(f"{OKTA}/api/v1/apps").mock(return_value=httpx.Response(200, json=[]))
    result = tools.okta_user_access(clients, "dana@example.com")
    assert result["count"] == 250
    assert len(result["groups"]) == tools.MAX_LIST
    assert result["truncated"] is True
