import base64
from datetime import UTC, datetime

import httpx
import respx

from it_admin_mcp.freshservice import FreshserviceClient

BASE = "https://example.freshservice.com"


@respx.mock
def test_user_tickets_maps_status_and_uses_basic_auth():
    route = respx.get(f"{BASE}/api/v2/tickets").mock(
        return_value=httpx.Response(
            200,
            json={"tickets": [{"id": 42, "subject": "VPN down", "status": 2, "priority": 3}]},
        )
    )
    client = FreshserviceClient("https://example.freshservice.com/", "api-key")
    tickets = client.user_tickets("dana@example.com", now=datetime(2026, 6, 1, tzinfo=UTC))

    request = route.calls[0].request
    expected = base64.b64encode(b"api-key:X").decode()
    assert request.headers["Authorization"] == f"Basic {expected}"
    assert request.url.params["email"] == "dana@example.com"
    assert request.url.params["updated_since"] == "2026-03-03T00:00:00Z"
    assert tickets == [
        {
            "id": 42,
            "subject": "VPN down",
            "status": "Open",
            "priority": "High",
            "type": None,
            "created_at": None,
            "updated_at": None,
            "due_by": None,
        }
    ]


@respx.mock
def test_get_ticket_truncates_long_descriptions():
    respx.get(f"{BASE}/api/v2/tickets/7").mock(
        return_value=httpx.Response(
            200, json={"ticket": {"id": 7, "status": 4, "description_text": "x" * 5000}}
        )
    )
    ticket = FreshserviceClient("example.freshservice.com", "k").get_ticket(7)
    assert ticket["status"] == "Resolved"
    assert len(ticket["description"]) == 1000
