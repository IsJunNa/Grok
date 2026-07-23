"""上游 403 自动禁用账号：标记判定、收集与禁用逻辑。"""

import json
import sys
import types
import unittest
from unittest.mock import patch

drission = types.ModuleType("DrissionPage")
drission.Chromium = type("Chromium", (), {})
drission.ChromiumOptions = type("ChromiumOptions", (), {})
drission_errors = types.ModuleType("DrissionPage.errors")
drission_errors.PageDisconnectedError = type("PageDisconnectedError", (Exception,), {})
curl_cffi = types.ModuleType("curl_cffi")
curl_cffi.requests = types.SimpleNamespace()
curl_cffi.CurlMime = type("CurlMime", (), {"addpart": lambda *a, **k: None, "close": lambda *a, **k: None})
sys.modules.setdefault("DrissionPage", drission)
sys.modules.setdefault("DrissionPage.errors", drission_errors)
sys.modules.setdefault("curl_cffi", curl_cffi)

import account_outputs


class DummyResponse:
    def __init__(self, payload=None, status_code=200, text=""):
        self._payload = payload or {}
        self.status_code = status_code
        self.text = text if text or payload is None else json.dumps(payload)

    def json(self):
        if self._payload:
            return self._payload
        return json.loads(self.text or "{}")


class Chenyme403DisableTests(unittest.TestCase):
    def setUp(self):
        account_outputs.configure_token_runtime(
            {
                "grok2api_remote_base": "https://grok.example.com",
                "grok2api_admin_username": "admin",
                "grok2api_admin_password": "secret",
            },
            lambda *a, **k: None,
            lambda *a, **k: None,
            lambda *a, **k: str(k),
            RuntimeError,
            RuntimeError,
        )

    def test_permission_403_markers(self):
        self.assertTrue(
            account_outputs._response_looks_like_permission_403(
                {"statusCode": 403, "operation": "responses", "errorCode": "upstream_unavailable"},
                [
                    {
                        "upstreamStatusCode": 403,
                        "responseBody": (
                            '{"code":"permission-denied","error":'
                            '"Access to the chat endpoint is denied."}'
                        ),
                    }
                ],
            )
        )
        self.assertTrue(
            account_outputs._response_looks_like_permission_403(
                {"statusCode": 403, "operation": "chat"}
            )
        )
        self.assertFalse(
            account_outputs._response_looks_like_permission_403(
                {"statusCode": 500, "operation": "responses"}
            )
        )
        self.assertFalse(
            account_outputs._response_looks_like_permission_403(
                {"statusCode": 403, "operation": "billing", "errorCode": "quota"}
            )
        )

    def test_disable_chenyme_accounts_on_403_dry_run(self):
        audits = [
            {
                "id": "10",
                "statusCode": 403,
                "operation": "responses",
                "accountId": "100",
                "accountName": "a@example.com",
                "provider": "grok_build",
                "errorCode": "upstream_unavailable",
            },
            {
                "id": "11",
                "statusCode": 403,
                "operation": "responses",
                "accountId": "100",
                "accountName": "a@example.com",
                "provider": "grok_build",
            },
            {
                "id": "12",
                "statusCode": 403,
                "operation": "responses",
                "accountId": "200",
                "accountName": "b@example.com",
                "provider": "grok_build",
            },
        ]
        detail = {
            "audit": audits[0],
            "attempts": [
                {
                    "upstreamStatusCode": 403,
                    "responseBody": '{"code":"permission-denied","error":"Access to the chat endpoint is denied."}',
                }
            ],
        }

        with patch.object(account_outputs, "_chenyme_admin_auth", return_value=("https://grok.example.com", "tok")), \
                patch.object(account_outputs, "list_chenyme_request_audits", return_value=audits), \
                patch.object(account_outputs, "get_chenyme_request_audit_detail", return_value=detail), \
                patch.object(account_outputs, "set_chenyme_accounts_enabled") as disable_mock:
            summary = account_outputs.disable_chenyme_accounts_on_403(
                dry_run=True,
                fetch_detail=False,
                log_callback=lambda m: None,
            )
        self.assertEqual(summary["matched"], 2)
        self.assertEqual(sorted(summary["disabled_ids"]), ["100", "200"])
        self.assertEqual(summary["disabled"], 0)
        self.assertTrue(summary["dry_run"])
        disable_mock.assert_not_called()

    def test_disable_chenyme_accounts_on_403_applies_batch(self):
        audits = [
            {
                "id": "20",
                "statusCode": 403,
                "operation": "responses",
                "accountId": "301",
                "accountName": "c@example.com",
                "provider": "grok_build",
            }
        ]
        with patch.object(account_outputs, "_chenyme_admin_auth", return_value=("https://grok.example.com", "tok")), \
                patch.object(account_outputs, "list_chenyme_request_audits", return_value=audits), \
                patch.object(account_outputs, "get_chenyme_request_audit_detail", return_value={"audit": audits[0], "attempts": []}), \
                patch.object(
                    account_outputs,
                    "set_chenyme_accounts_enabled",
                    return_value={"updated": 1, "ids": ["301"], "mode": "batch"},
                ) as disable_mock:
            summary = account_outputs.disable_chenyme_accounts_on_403(
                dry_run=False,
                fetch_detail=False,
                log_callback=lambda m: None,
            )
        self.assertEqual(summary["disabled"], 1)
        self.assertEqual(summary["disabled_ids"], ["301"])
        disable_mock.assert_called_once()
        args, kwargs = disable_mock.call_args
        self.assertEqual(args[0], ["301"])
        self.assertFalse(args[1])

    def test_set_chenyme_accounts_enabled_batch_payload(self):
        calls = []

        def fake_json(method, url, *, access_token, json_body=None, timeout=30):
            calls.append((method, url, json_body))
            return {"data": {"updated": 2}}

        with patch.object(account_outputs, "_chenyme_json", side_effect=fake_json):
            result = account_outputs.set_chenyme_accounts_enabled(
                ["1", "2"],
                False,
                provider="grok_build",
                access_token="tok",
                root="https://grok.example.com",
            )
        self.assertEqual(result["updated"], 2)
        self.assertEqual(result["mode"], "batch")
        self.assertEqual(calls[0][0], "PATCH")
        self.assertIn("/accounts/batch", calls[0][1])
        self.assertEqual(calls[0][2]["enabled"], False)
        self.assertEqual(calls[0][2]["ids"], ["1", "2"])


if __name__ == "__main__":
    unittest.main()
