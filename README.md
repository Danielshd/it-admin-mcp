# it-admin-mcp

[![CI](https://github.com/Danielshd/it-admin-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Danielshd/it-admin-mcp/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A **read-only MCP server** that lets an AI assistant answer IT helpdesk and security questions by looking things up in **Okta** (identity), **Jamf Pro** (Mac devices) and **Freshservice** (helpdesk tickets).

> "Why can't Dana log in, is her laptop encrypted, and does she already have a ticket open?"
>
> That question normally means opening three admin consoles. With this server, an assistant calls one tool (`user_360`) and gets the answer from all three systems in a few seconds, without being able to change anything.

## Why I built it

In IT support most questions are lookups across several systems: who is this user, which groups and apps do they have, which laptop is theirs, is it healthy, what did they already ask the helpdesk. I wanted an assistant to do those lookups for me, **safely**:

- it must never be able to change anything (no "oops, the AI removed a group"),
- it must only see what it needs (no phone numbers, no thousands of rows),
- and the credentials it uses must be least-privilege and never leak.

This project is a clean, generic version of that idea that anyone can run against their own tenants.

## What it can do

| Ask the assistant | Tool it uses | Systems |
| --- | --- | --- |
| "Give me the full picture on dana@company.com" | `user_360` | Okta + Jamf + Freshservice |
| "Find the user called Levi" | `okta_find_user` | Okta |
| "Which groups and apps does dana@company.com have?" | `okta_user_access` | Okta |
| "Any password-spray signs in the last 24h?" | `okta_failed_logins` | Okta System Log |
| "Who hasn't logged in for 90 days?" | `okta_inactive_users` | Okta |
| "Who is in the Engineering group?" | `okta_group_members` | Okta |
| "Find laptop serial C02XK1..." | `jamf_find_computer` | Jamf Pro |
| "Is computer 1234 encrypted and compliant?" | `jamf_computer_security` | Jamf Pro |
| "Which Macs haven't checked in for 30 days?" | `jamf_stale_computers` | Jamf Pro |
| "What tickets did dana@company.com open recently?" | `freshservice_user_tickets` | Freshservice |
| "Show me ticket 4821" | `freshservice_get_ticket` | Freshservice |

## How it works

```mermaid
flowchart LR
    A["AI assistant<br/>(any MCP client)"] -- "MCP over stdio<br/>JSON-RPC" --> S["it-admin-mcp<br/>(this server)"]
    S -- "HTTPS GET<br/>SSWS token" --> O["Okta API"]
    S -- "HTTPS GET<br/>OAuth bearer" --> J["Jamf Pro API"]
    S -- "HTTPS GET<br/>API key" --> F["Freshservice API"]
```

1. The MCP client (an IDE or desktop AI assistant) starts the server as a local process and talks to it over **stdin/stdout** using the **Model Context Protocol**.
2. On start, the client asks for the list of tools. Each tool has a name, a description and typed parameters. The assistant reads the descriptions to decide which tool fits the question.
3. When the assistant calls a tool, the server makes **only HTTPS GET requests** to the vendor APIs, trims the result to the useful fields and returns JSON.
4. If a system is not configured or fails, the tool returns `{"error": "..."}` instead of crashing, so the assistant can explain what is missing. `user_360` still returns the other systems.

## Security design

| Risk | What this server does |
| --- | --- |
| The assistant changes something by mistake | **Read-only by construction:** the API clients only implement GET calls (the only POST is Jamf's token request). Every tool is also marked `readOnlyHint` in MCP so clients know it is safe. |
| Over-privileged credentials | Setup below uses a **read-only admin role** in each system. Even a bug could not write. |
| Credentials sent in clear text | Okta and Jamf URLs **must be `https://`** or the server refuses to start that client. |
| Token leaking into logs or errors | Errors contain only the method, path and HTTP status, never headers. Logging goes to stderr. |
| Token sent to another host | Pagination `Link` headers are only followed if they stay on the same API host. |
| Injection through user input | Okta logins are URL-encoded in paths (empty or dot-only values are rejected), Jamf search terms are stripped of RSQL operators, Jamf IDs must be numeric, ticket IDs are cast to int. |
| Too much personal data in the AI's context or logs | User and device records are reduced to the fields an admin needs (no phone numbers, addresses, etc.). Lists are capped at 200 rows. Request URLs (which contain searched emails) are not logged. |
| API rate limits | On HTTP 429 the client waits (using `Retry-After` / Okta's `X-Rate-Limit-Reset`, max 30 s) and retries once. |

## Tech stack and why

| Technology | Why I chose it |
| --- | --- |
| **Python 3.11+** | The standard language for IT automation; readable for admins who are not full-time developers. |
| **[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (`FastMCP`)** | The official SDK. A tool is a normal Python function: the type hints become the JSON schema and the docstring becomes the description the AI reads. |
| **httpx** | Modern HTTP client with timeouts, connection pooling and easy `Link`-header pagination (`response.links`). |
| **respx + pytest** | `respx` intercepts httpx calls, so tests run against realistic fake API responses with no real tenant or network. |
| **ruff** | Linter and formatter in one, including the `S` (bandit) security rules. |
| **Docker** (slim image, non-root user) | Run the server without installing Python; the same image works on any machine. |
| **GitHub Actions + Trivy** | CI runs lint and tests on Python 3.11, 3.12 and 3.13, builds the image and fails on critical, fixable vulnerabilities. |

## Setup

### 1. Create least-privilege credentials

You only need the systems you use. Tools for a system without credentials return a clear "not configured" message.

**Okta**
1. Create a dedicated service user (for example `svc-it-mcp@company.com`).
2. *Security → Administrators →* give it the **Read-Only Administrator** role.
3. Sign in as that user, then *Security → API → Tokens → Create token*. The token has the same (read-only) rights as the user.

**Jamf Pro**
1. *Settings → System → API roles and clients → API Roles:* create a role with only **Read Computers**.
2. *API Clients:* create a client with that role, enable it and generate a client secret.

**Freshservice**
1. Create a dedicated agent with a custom role that can only **view** tickets.
2. As that agent, open *Profile settings* and copy the API key.

### 2. Install

```bash
git clone https://github.com/Danielshd/it-admin-mcp.git
cd it-admin-mcp
python -m venv .venv && source .venv/bin/activate
pip install .
```

Put the credentials in your MCP client's config (next step). `.env.example` lists every variable; copy it to `.env` if you run the server with Docker (`--env-file`).

### 3. Connect it to your MCP client

Most MCP clients use a JSON config like this (the file location depends on the client):

```json
{
  "mcpServers": {
    "it-admin": {
      "command": "/path/to/it-admin-mcp/.venv/bin/it-admin-mcp",
      "env": {
        "OKTA_ORG_URL": "https://yourcompany.okta.com",
        "OKTA_API_TOKEN": "...",
        "JAMF_URL": "https://yourcompany.jamfcloud.com",
        "JAMF_CLIENT_ID": "...",
        "JAMF_CLIENT_SECRET": "...",
        "FRESHSERVICE_DOMAIN": "yourcompany.freshservice.com",
        "FRESHSERVICE_API_KEY": "..."
      }
    }
  }
}
```

Or run it with Docker:

```bash
docker build -t it-admin-mcp .
# MCP client command: docker run -i --rm --env-file /path/to/.env it-admin-mcp
```

## Example

`user_360("dana@company.com")` returns (shortened):

```json
{
  "email": "dana@company.com",
  "okta": {
    "user": {"login": "dana@company.com", "name": "Dana Levi", "status": "LOCKED_OUT",
             "department": "Finance", "last_login": "2026-05-29T07:12:44.000Z"},
    "group_count": 14,
    "groups": ["Everyone", "Finance", "VPN-Users", "..."]
  },
  "jamf": {
    "computers": [{"id": 1234, "name": "Dana-MBP", "serial": "C02XK1ABCDEF",
                   "os_version": "15.5", "last_check_in": "2026-05-31T18:02:10Z"}]
  },
  "freshservice": {
    "open": [{"id": 4821, "subject": "Can't log in after password change",
              "status": "Open", "priority": "High"}],
    "recent_count": 3
  }
}
```

## Run the tests

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

The tests never touch a real tenant: every API response is faked with `respx`. They cover pagination, rate-limit retry, token caching, RSQL sanitizing, security-issue detection, partial results in `user_360`, and that all tools are registered as read-only.

## Project structure

```
it_admin_mcp/
├── server.py        # MCP server: registers the tools and their descriptions
├── tools.py         # tool logic as plain functions (easy to test), user_360
├── config.py        # settings from environment variables, lazy client creation
├── http.py          # shared HTTP helpers: errors, 429 retry, safe pagination
├── okta.py          # Okta users, groups, apps, System Log
├── jamf.py          # Jamf Pro inventory, security posture, stale devices
└── freshservice.py  # Freshservice tickets
tests/               # pytest + respx, one file per module
```

## Limitations and next steps

- **Local (stdio) only.** A shared, hosted version would use MCP's HTTP transport with OIDC sign-in, so each person's tool access follows their identity-provider groups.
- **OAuth for Okta.** An Okta API service app with scoped `okta.*.read` permissions is stricter than an SSWS token.
- **More systems:** Google Workspace (Admin SDK), Slack, Microsoft Entra ID.
- **Write actions** (unlock user, reset MFA) only behind an explicit human approval step.
- **MCP SDK 2.x.** The server uses the stable 1.x SDK (`mcp<2`). Version 2 renamed `FastMCP` to `MCPServer`; migrating is a small, deliberate change.

## License

[MIT](LICENSE)
