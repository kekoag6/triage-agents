"""OllamaBackend: loopback only, no proxies, structured-output request, failures degrade the run."""
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from helpers import TmpDirCase, alert

from triage.backend_ollama import BackendError, OllamaBackend
from triage.model import PLAN_SCHEMA, VERDICT_SCHEMA, PromptedModel
from triage.schema import NEEDS_HUMAN_REVIEW


class FakeOllama:
    """A tiny local HTTP server that speaks enough of /api/chat for tests."""

    def __init__(self, replies):
        self.replies, self.requests = list(replies), []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append((self.path, body))
                reply = outer.replies.pop(0) if len(outer.replies) > 1 else outer.replies[0]
                if isinstance(reply, int):
                    self.send_response(reply)
                    self.end_headers()
                    return
                data = json.dumps({"message": {"role": "assistant", "content": reply}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class LoopbackOnlyTest(unittest.TestCase):
    def test_refuses_non_loopback_hosts(self):
        for url in ("http://10.0.0.5:11434", "http://ollama.example:11434", "https://127.0.0.1:11434",
                    "http://0.0.0.0:11434", "http://127.0.0.1.example:11434", "ftp://localhost"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                OllamaBackend("m", base_url=url)

    def test_accepts_loopback_hosts(self):
        for url in ("http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434"):
            OllamaBackend("m", base_url=url)

    def test_proxy_settings_are_ignored(self):
        fake = FakeOllama(['{"steps": []}'])
        self.addCleanup(fake.close)
        env = {"HTTP_PROXY": "http://203.0.113.9:3128", "http_proxy": "http://203.0.113.9:3128", "NO_PROXY": ""}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(OllamaBackend("m", base_url=fake.url).complete("s", "u"), '{"steps": []}')
        self.assertEqual(len(fake.requests), 1)  # reached the local server, not the proxy


class RequestShapeTest(TmpDirCase):
    def test_pipeline_sends_structured_deterministic_requests(self):
        fake = FakeOllama(['{"steps": ["user_signin_history", "ip_reputation", "related_alerts"]}',
                           '{"verdict": "true_positive", "confidence": 0.9, "rationale": "MFA fatigue then TI hit",'
                           ' "suggested_actions": []}'])
        self.addCleanup(fake.close)
        model = PromptedModel(OllamaBackend("qwen3:14b", base_url=fake.url), name="ollama:qwen3:14b")
        [r] = self.run_batch([alert("A01")], model=model)
        self.assertEqual(r.final_verdict, "true_positive")
        (p1, plan_req), (p2, verdict_req) = fake.requests
        self.assertEqual((p1, p2), ("/api/chat", "/api/chat"))
        self.assertEqual(plan_req["format"], PLAN_SCHEMA)
        self.assertEqual(verdict_req["format"], VERDICT_SCHEMA)
        for req in (plan_req, verdict_req):
            self.assertFalse(req["stream"])
            self.assertEqual(req["options"]["temperature"], 0)
            self.assertEqual(req["model"], "qwen3:14b")
            self.assertIn("<untrusted_data>", req["messages"][1]["content"])

    def test_server_error_degrades_to_human_review(self):
        fake = FakeOllama([500])
        self.addCleanup(fake.close)
        model = PromptedModel(OllamaBackend("m", base_url=fake.url), name="ollama:m")
        [r] = self.run_batch([alert("A02")], model=model)
        self.assertEqual(r.final_verdict, NEEDS_HUMAN_REVIEW)
        self.assertIn("BackendError", r.model_error)

    def test_unreachable_server_raises_backend_error(self):
        with self.assertRaises(BackendError):
            OllamaBackend("m", base_url="http://127.0.0.1:9", timeout_s=2).complete("s", "u")


if __name__ == "__main__":
    unittest.main()
