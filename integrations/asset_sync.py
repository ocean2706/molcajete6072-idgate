"""Draft asset management interconnectors (NetBox, Snipe-IT, GLPI) for molcajete6072-idgate."""

from typing import Protocol


class AssetConnector(Protocol):
    def list_hosts(self) -> list[dict]: ...


class NetBoxAssetConnector:
    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/")
        self.token = token

    def list_hosts(self) -> list[dict]:
        """Draft: fetch devices/VMs & tenant/site metadata from NetBox."""
        return []


class SnipeItConnector:
    def __init__(self, url: str, api_key: str):
        self.url = url.rstrip("/")
        self.api_key = api_key

    def list_hosts(self) -> list[dict]:
        """Draft: GET {self.url}/api/v1/hardware."""
        return []


class GlpiConnector:
    def __init__(self, url: str, app_token: str, user_token: str):
        self.url = url.rstrip("/")
        self.app_token = app_token
        self.user_token = user_token

    def list_hosts(self) -> list[dict]:
        """Draft: GET {self.url}/apirest.php/Computer."""
        return []
