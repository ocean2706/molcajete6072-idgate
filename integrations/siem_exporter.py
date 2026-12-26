"""Draft SIEM exporter (Wazuh, Graylog, OpenSearch/ELK) via Syslog/CEF or JSON webhook."""

import json
import socket
import time
from typing import Any


def format_cef(event_type: str, severity: int, fields: dict[str, Any]) -> str:
    ext = " ".join(f"{k}={v}" for k, v in fields.items())
    return f"CEF:0|Molcajete|IdGate|0.1.0|{event_type}|{event_type}|{severity}|{ext}"


class SiemExporter:
    def __init__(self, syslog_host: str | None = None, syslog_port: int = 514, webhook_url: str | None = None):
        self.syslog_host = syslog_host
        self.syslog_port = syslog_port
        self.webhook_url = webhook_url

    def emit(self, event_type: str, severity: int, **fields: Any) -> dict[str, Any]:
        payload = {"ts": int(time.time()), "event": event_type, "severity": severity, **fields}
        if self.syslog_host:
            msg = format_cef(event_type, severity, fields).encode("utf-8")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(msg, (self.syslog_host, self.syslog_port))
        return payload
