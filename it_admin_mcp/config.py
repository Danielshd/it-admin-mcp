"""Settings come from environment variables. Each system is optional."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from .freshservice import FreshserviceClient
from .jamf import JamfClient
from .okta import OktaClient


class NotConfigured(RuntimeError):
    """A tool was called for a system whose credentials are not set."""


@dataclass(frozen=True)
class Settings:
    okta_org_url: str | None = None
    okta_api_token: str | None = None
    jamf_url: str | None = None
    jamf_client_id: str | None = None
    jamf_client_secret: str | None = None
    freshservice_domain: str | None = None
    freshservice_api_key: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        return cls(**{field: env.get(field.upper()) or None for field in cls.__dataclass_fields__})


def require_https(url: str, name: str) -> str:
    if not url.startswith("https://"):
        raise NotConfigured(f"{name} must start with https:// so credentials are never sent in clear text")
    return url


class Clients:
    """Creates each API client the first time a tool needs it."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._okta: OktaClient | None = None
        self._jamf: JamfClient | None = None
        self._freshservice: FreshserviceClient | None = None

    @property
    def okta(self) -> OktaClient:
        s = self.settings
        if self._okta is None:
            if not (s.okta_org_url and s.okta_api_token):
                raise NotConfigured("Okta is not configured: set OKTA_ORG_URL and OKTA_API_TOKEN")
            self._okta = OktaClient(require_https(s.okta_org_url, "OKTA_ORG_URL"), s.okta_api_token)
        return self._okta

    @property
    def jamf(self) -> JamfClient:
        s = self.settings
        if self._jamf is None:
            if not (s.jamf_url and s.jamf_client_id and s.jamf_client_secret):
                raise NotConfigured(
                    "Jamf is not configured: set JAMF_URL, JAMF_CLIENT_ID and JAMF_CLIENT_SECRET"
                )
            self._jamf = JamfClient(
                require_https(s.jamf_url, "JAMF_URL"), s.jamf_client_id, s.jamf_client_secret
            )
        return self._jamf

    @property
    def freshservice(self) -> FreshserviceClient:
        s = self.settings
        if self._freshservice is None:
            if not (s.freshservice_domain and s.freshservice_api_key):
                raise NotConfigured(
                    "Freshservice is not configured: set FRESHSERVICE_DOMAIN and FRESHSERVICE_API_KEY"
                )
            self._freshservice = FreshserviceClient(s.freshservice_domain, s.freshservice_api_key)
        return self._freshservice
