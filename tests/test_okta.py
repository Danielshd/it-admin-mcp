from datetime import UTC, datetime

import httpx
import pytest
import respx

from it_admin_mcp.http import ApiError
from it_admin_mcp.okta import OktaClient

BASE = "https://example.okta.com"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def user(uid, login, last_login=None, status="ACTIVE"):
    return {
        "id": uid,
        "status": status,
        "lastLogin": last_login,
        "profile": {
            "login": login,
            "email": login,
            "firstName": "Dana",
            "lastName": "Levi",
            "mobilePhone": "+972-50-000-0000",
        },
    }


@pytest.fixture
def okta():
    return OktaClient(BASE, "test-token")


@respx.mock
def test_find_users_sends_token_and_drops_unneeded_fields(okta):
    route = respx.get(f"{BASE}/api/v1/users", params={"q": "dana"}).mock(
        return_value=httpx.Response(200, json=[user("00u1", "dana@example.com")])
    )
    users = okta.find_users("dana")
    assert route.calls[0].request.headers["Authorization"] == "SSWS test-token"
    assert users[0]["name"] == "Dana Levi"
    assert "mobilePhone" not in str(users)  # data minimization


@respx.mock
def test_get_user_encodes_the_path(okta):
    route = respx.get(f"{BASE}/api/v1/users/..%2Fadmin").mock(
        return_value=httpx.Response(200, json=user("00u1", "x@example.com"))
    )
    okta.get_user("../admin")
    assert route.called


@respx.mock
def test_group_members_follows_pagination(okta):
    respx.get(f"{BASE}/api/v1/groups").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"id": "00g1", "profile": {"name": "Engineering-All"}},
                {"id": "00g2", "profile": {"name": "Engineering"}},
            ],
        )
    )
    page2 = f"{BASE}/api/v1/groups/00g2/users?after=abc&limit=200"
    respx.get(f"{BASE}/api/v1/groups/00g2/users", params={"after": "abc"}).mock(
        return_value=httpx.Response(200, json=[user("00u2", "b@example.com")])
    )
    respx.get(f"{BASE}/api/v1/groups/00g2/users").mock(
        return_value=httpx.Response(
            200,
            json=[user("00u1", "a@example.com")],
            headers={"Link": f'<{page2}>; rel="next"'},
        )
    )
    result = okta.group_members("engineering")
    assert result["group"]["id"] == "00g2"  # exact name match, not the first fuzzy result
    assert [m["login"] for m in result["members"]] == ["a@example.com", "b@example.com"]


@respx.mock
def test_group_members_unknown_group_suggests_similar(okta):
    respx.get(f"{BASE}/api/v1/groups").mock(
        return_value=httpx.Response(200, json=[{"id": "00g1", "profile": {"name": "Eng-Admins"}}])
    )
    result = okta.group_members("Eng")
    assert result["similar_groups"] == ["Eng-Admins"]


@respx.mock
def test_pagination_refuses_links_to_other_hosts(okta):
    respx.get(f"{BASE}/api/v1/users").mock(
        return_value=httpx.Response(
            200,
            json=[user("00u1", "a@example.com")],
            headers={"Link": '<https://evil.example/steal>; rel="next"'},
        )
    )
    with pytest.raises(ApiError, match="different host"):
        okta.inactive_users(90, now=NOW)


@respx.mock
def test_inactive_users_includes_never_logged_in(okta):
    respx.get(f"{BASE}/api/v1/users").mock(
        return_value=httpx.Response(
            200,
            json=[
                user("00u1", "recent@example.com", "2026-05-30T10:00:00.000Z"),
                user("00u2", "old@example.com", "2025-01-01T10:00:00.000Z"),
                user("00u3", "never@example.com", None),
            ],
        )
    )
    logins = [u["login"] for u in okta.inactive_users(90, now=NOW)]
    assert logins == ["never@example.com", "old@example.com"]


@respx.mock
def test_failed_logins_groups_by_user_and_ip(okta):
    def event(login, ip):
        return {
            "published": "2026-06-01T11:00:00.000Z",
            "actor": {"alternateId": login},
            "client": {"ipAddress": ip, "geographicalContext": {"country": "NL"}},
            "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
        }

    route = respx.get(f"{BASE}/api/v1/logs").mock(
        return_value=httpx.Response(
            200,
            json=[event("a@x.com", "1.1.1.1"), event("a@x.com", "2.2.2.2"), event("b@x.com", "1.1.1.1")],
        )
    )
    result = okta.failed_logins(hours=24, limit=2, now=NOW)
    params = route.calls[0].request.url.params
    assert params["since"] == "2026-05-31T12:00:00.000Z"
    assert params["until"] == "2026-06-01T12:00:00.000Z"
    assert 'outcome.result eq "FAILURE"' in params["filter"]
    assert result["total_failures"] == 3
    assert result["truncated"] is False
    assert result["top_users"][0] == {"user": "a@x.com", "failures": 2}
    assert result["distinct_ips"] == 2
    assert len(result["events"]) == 2


@respx.mock
def test_rate_limit_waits_and_retries_once(okta, monkeypatch):
    slept = []
    monkeypatch.setattr("it_admin_mcp.http.time.sleep", slept.append)
    respx.get(f"{BASE}/api/v1/users").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "3"}),
            httpx.Response(200, json=[]),
        ]
    )
    assert okta.find_users("x") == []
    assert slept == [3.0]


@respx.mock
def test_api_errors_do_not_leak_the_token(okta):
    respx.get(f"{BASE}/api/v1/users").mock(return_value=httpx.Response(401))
    with pytest.raises(ApiError) as err:
        okta.find_users("x")
    assert "401" in str(err.value)
    assert "test-token" not in str(err.value)


@pytest.mark.parametrize("bad", ["", " ", ".", ".."])
def test_get_user_needs_a_real_identifier(okta, bad):
    with pytest.raises(ValueError):
        okta.get_user(bad)


@respx.mock
def test_user_apps_filters_by_user_id(okta):
    route = respx.get(f"{BASE}/api/v1/apps").mock(
        return_value=httpx.Response(200, json=[{"id": "0oa1", "label": "Slack", "status": "ACTIVE"}])
    )
    assert okta.user_apps("00u1") == [{"id": "0oa1", "label": "Slack", "status": "ACTIVE"}]
    assert route.calls[0].request.url.params["filter"] == 'user.id eq "00u1"'


@respx.mock
def test_empty_page_ends_pagination_even_with_a_next_link(okta):
    route = respx.get(f"{BASE}/api/v1/users").mock(
        return_value=httpx.Response(
            200, json=[], headers={"Link": f'<{BASE}/api/v1/users?after=x>; rel="next"'}
        )
    )
    assert okta.inactive_users(90, now=NOW) == []
    assert route.call_count == 1


def test_retry_delay_uses_okta_reset_header(monkeypatch):
    from it_admin_mcp.http import retry_delay

    monkeypatch.setattr("it_admin_mcp.http.time.time", lambda: 1000.0)
    assert retry_delay(httpx.Response(429, headers={"X-Rate-Limit-Reset": "1005"})) == 5.0
    assert retry_delay(httpx.Response(429, headers={"X-Rate-Limit-Reset": "99999"})) == 30  # capped
