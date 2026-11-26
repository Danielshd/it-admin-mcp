from datetime import UTC, datetime

import httpx
import pytest
import respx

from it_admin_mcp.jamf import JamfClient, sanitize_rsql

BASE = "https://example.jamfcloud.com"
NOW = datetime(2026, 6, 1, tzinfo=UTC)


def computer(cid, name, last_contact, email="dana@example.com"):
    return {
        "id": cid,
        "general": {"name": name, "lastContactTime": last_contact},
        "hardware": {"serialNumber": f"SN{cid}", "model": "MacBook Pro"},
        "operatingSystem": {"version": "15.5"},
        "userAndLocation": {"username": "dana", "email": email},
    }


@pytest.fixture
def jamf():
    return JamfClient(BASE, "client-id", "client-secret")


def mock_token():
    return respx.post(f"{BASE}/api/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 1200})
    )


@respx.mock
def test_token_is_fetched_once_and_reused(jamf):
    token = mock_token()
    inventory = respx.get(f"{BASE}/api/v1/computers-inventory").mock(
        return_value=httpx.Response(200, json={"totalCount": 0, "results": []})
    )
    jamf.find_computers("mac")
    jamf.find_computers("book")
    assert token.call_count == 1
    assert inventory.calls[0].request.headers["Authorization"] == "Bearer tok"
    assert b"grant_type=client_credentials" in token.calls[0].request.content


@respx.mock
def test_find_computers_builds_safe_rsql_filter(jamf):
    mock_token()
    route = respx.get(f"{BASE}/api/v1/computers-inventory").mock(
        return_value=httpx.Response(
            200, json={"totalCount": 1, "results": [computer("7", "Dana-MBP", "2026-05-30T08:00:00Z")]}
        )
    )
    result = jamf.find_computers('dana",general.name=="*')
    rsql = route.calls[0].request.url.params["filter"]
    # quotes, commas and "==" were stripped, so the input stays one harmless search term
    assert '"*danageneral.name*"' in rsql
    assert rsql.count("==") == 4
    assert result[0]["serial"] == "SN7"


def test_sanitize_rsql_keeps_normal_search_terms():
    assert sanitize_rsql("dana.levi@example.com") == "dana.levi@example.com"
    assert sanitize_rsql("C02X;(DROP)*") == "C02XDROP"


@respx.mock
def test_stale_computers_pages_through_inventory(jamf):
    mock_token()
    respx.get(f"{BASE}/api/v1/computers-inventory", params={"page": "1"}).mock(
        return_value=httpx.Response(200, json={"totalCount": 3, "results": [computer("3", "never", None)]})
    )
    respx.get(f"{BASE}/api/v1/computers-inventory", params={"page": "0"}).mock(
        return_value=httpx.Response(
            200,
            json={
                "totalCount": 3,
                "results": [
                    computer("1", "fresh", "2026-05-31T08:00:00Z"),
                    computer("2", "old", "2026-01-01T08:00:00Z"),
                ],
            },
        )
    )
    stale = jamf.stale_computers(30, now=NOW)
    assert [c["name"] for c in stale] == ["never", "old"]


@respx.mock
def test_computer_security_lists_issues(jamf):
    mock_token()
    data = computer("9", "Dana-MBP", "2026-03-01T08:00:00Z")
    data["security"] = {"sipStatus": "DISABLED", "firewallEnabled": False, "gatekeeperStatus": "DISABLED"}
    data["diskEncryption"] = {"bootPartitionEncryptionDetails": {"partitionFileVault2State": "UNENCRYPTED"}}
    route = respx.get(f"{BASE}/api/v1/computers-inventory-detail/9").mock(
        return_value=httpx.Response(200, json=data)
    )
    report = jamf.computer_security("9", now=NOW)
    assert route.called
    assert len(report["issues"]) == 5
    assert report["posture"]["filevault"] == "UNENCRYPTED"


@respx.mock
def test_healthy_computer_has_no_issues(jamf):
    mock_token()
    data = computer("9", "Dana-MBP", "2026-05-31T08:00:00Z")
    data["security"] = {"sipStatus": "ENABLED", "firewallEnabled": True, "gatekeeperStatus": "APP_STORE"}
    data["diskEncryption"] = {"bootPartitionEncryptionDetails": {"partitionFileVault2State": "ENCRYPTED"}}
    respx.get(f"{BASE}/api/v1/computers-inventory-detail/9").mock(return_value=httpx.Response(200, json=data))
    assert jamf.computer_security("9", now=NOW)["issues"] == []


def test_computer_security_rejects_non_numeric_ids(jamf):
    with pytest.raises(ValueError):
        jamf.computer_security("../../api/v1/users")


def test_computers_for_email_with_an_empty_search_term_asks_nothing(jamf):
    assert jamf.computers_for_email("!!!") == []
