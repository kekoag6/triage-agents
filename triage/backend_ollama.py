"""Backend for PromptedModel that calls a local Ollama server.

The only pipeline module allowed to open a network connection (a test checks
this), and it only talks to a loopback address: the constructor refuses any
other host, and proxy environment variables are ignored so a request to
localhost can never be routed elsewhere. Logs and alert text are therefore
never sent off this machine.

Ollama API used: POST /api/chat with `format` set to a JSON schema
(structured output), `stream: false`, temperature 0 and a fixed seed.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

LOOPBACK_NAMES = {"localhost"}


def _is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class BackendError(Exception):
    """The local model server could not produce a reply."""


class OllamaBackend:
    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434", timeout_s: float = 180.0,
                 num_predict: int = 1024, seed: int = 7, think: bool = False):
        parsed = urlparse(base_url)
        if parsed.scheme != "http" or not parsed.hostname or not _is_loopback(parsed.hostname):
            raise ValueError(f"OllamaBackend only talks to a loopback address, not {base_url!r}")
        self.model = model
        self.url = f"http://{parsed.netloc}/api/chat"
        self.timeout_s = timeout_s
        self.options = {"temperature": 0, "seed": seed, "num_predict": num_predict}
        self.think = think
        # No proxies, ever: a localhost request must not be forwarded by HTTP(S)_PROXY settings.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def complete(self, system: str, user: str, schema: dict | None = None) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "think": self.think,
            "options": self.options,
        }
        if schema is not None:
            body["format"] = schema
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                payload = json.loads(resp.read().decode())
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise BackendError(f"local model call failed: {type(exc).__name__}: {exc}") from None
        content = (payload.get("message") or {}).get("content")
        if not isinstance(content, str):
            raise BackendError("local model reply has no message content")
        return content
