"""验证 grok2api 远端 token 入池：chenyme web/import 优先，jiujiu532 tokens/add 回退。"""

import json
import sys
import types
import unittest
from unittest.mock import patch

# Keep this unit test independent from optional browser/network dependencies.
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
import grok_register_ttk as app


class DummyResponse:
    def __init__(self, payload=None, status_code=200, reason="", headers=None, text=""):
        self._payload = payload or {}
        self.status_code = status_code
        self.reason = reason
        self.headers = headers or {}
        self.text = text if text or payload is None else json.dumps(payload)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP Error {self.status_code}: {self.reason}")

    def json(self):
        if self._payload:
            return self._payload
        return json.loads(self.text or "{}")


class Grok2ApiRemotePoolTests(unittest.TestCase):
    def setUp(self):
        self.original_config = app.config.copy()

    def tearDown(self):
        app.config = self.original_config

    def _configure(self, **overrides):
        base = {
            "grok2api_remote_base": "https://grok.example.com",
            "grok2api_remote_app_key": "app-secret",
            "grok2api_pool_name": "ssoBasic",
            "grok2api_allow_legacy_full_save": False,
            "grok2api_admin_username": "admin",
            "grok2api_admin_password": "",
            "grok2api_upload_providers": ["web"],
            "grok2api_auto_add_remote": True,
            "grok2api_auto_add_console": False,
            "grok2api_auto_import_cpa": False,
            **overrides,
        }
        # 若测试只改布尔开关而未给 upload_providers，按布尔推导
        if "grok2api_upload_providers" not in overrides:
            providers = []
            if base.get("grok2api_auto_import_cpa"):
                providers.append("build")
            if base.get("grok2api_auto_add_remote"):
                providers.append("web")
            if base.get("grok2api_auto_add_console"):
                providers.append("console")
            base["grok2api_upload_providers"] = providers or ["web"]
        app.config.update(base)

    def test_get_grok2api_site_root_strips_admin_suffixes(self):
        self.assertEqual(
            app.get_grok2api_site_root("https://grok.example.com/admin/api"),
            "https://grok.example.com",
        )
        self.assertEqual(
            app.get_grok2api_site_root("https://grok.example.com/dashboard"),
            "https://grok.example.com",
        )
        self.assertEqual(
            app.get_grok2api_site_root("https://grok-api.zhujump.com"),
            "https://grok-api.zhujump.com",
        )

    def test_chenyme_import_is_preferred_when_admin_password_configured(self):
        self._configure(
            grok2api_admin_password="secret",
            grok2api_remote_app_key="",
            grok2api_upload_providers=["web", "console"],
            grok2api_auto_add_remote=True,
            grok2api_auto_add_console=True,
        )
        login_calls = []
        web_calls = []
        console_calls = []

        def fake_login(base, username, password, log_callback=None):
            login_calls.append((base, username, password))
            return "access-token-1"

        def fake_web(base, access_token, raw_token, email="", tier="auto", log_callback=None):
            web_calls.append((base, access_token, raw_token, email, tier))
            return True

        def fake_console(base, access_token, raw_token, email="", log_callback=None):
            console_calls.append((base, access_token, raw_token, email))
            return True

        with patch.object(account_outputs, "login_chenyme_admin", side_effect=fake_login), \
                patch.object(account_outputs, "import_sso_to_chenyme_web", side_effect=fake_web), \
                patch.object(account_outputs, "import_sso_to_chenyme_console", side_effect=fake_console), \
                patch.object(app, "http_post") as post_mock:
            ok = app.add_token_to_grok2api_remote_pool("sso=abc123", email="a@example.com")

        self.assertTrue(ok)
        self.assertEqual(login_calls, [("https://grok.example.com", "admin", "secret")])
        self.assertEqual(web_calls, [
            ("https://grok.example.com", "access-token-1", "abc123", "a@example.com", "basic"),
        ])
        self.assertEqual(console_calls, [
            ("https://grok.example.com", "access-token-1", "abc123", "a@example.com"),
        ])
        post_mock.assert_not_called()

    def test_chenyme_console_import_can_be_disabled(self):
        self._configure(
            grok2api_admin_password="secret",
            grok2api_remote_app_key="",
            grok2api_upload_providers=["web"],
            grok2api_auto_add_remote=True,
            grok2api_auto_add_console=False,
        )
        console_calls = []

        with patch.object(account_outputs, "login_chenyme_admin", return_value="tok"), \
                patch.object(account_outputs, "import_sso_to_chenyme_web", return_value=True), \
                patch.object(
                    account_outputs,
                    "import_sso_to_chenyme_console",
                    side_effect=lambda *a, **k: console_calls.append(1) or True,
                ):
            ok = app.add_token_to_grok2api_remote_pool("sso=abc123", email="a@example.com")

        self.assertTrue(ok)
        self.assertEqual(console_calls, [])

    def test_build_only_skips_sso_remote_pool(self):
        self._configure(
            grok2api_admin_password="secret",
            grok2api_remote_app_key="",
            grok2api_upload_providers=["build"],
            grok2api_auto_import_cpa=True,
            grok2api_auto_add_remote=False,
            grok2api_auto_add_console=False,
        )
        with patch.object(account_outputs, "login_chenyme_admin") as login_mock, \
                patch.object(account_outputs, "import_sso_to_chenyme_web") as web_mock, \
                patch.object(account_outputs, "import_sso_to_chenyme_console") as console_mock:
            ok = app.add_token_to_grok2api_remote_pool("sso=abc123", email="a@example.com")
        self.assertTrue(ok)
        login_mock.assert_not_called()
        web_mock.assert_not_called()
        console_mock.assert_not_called()

    def test_chenyme_pool_name_maps_sso_super_to_web_tier_super(self):
        self._configure(
            grok2api_admin_password="secret",
            grok2api_pool_name="ssoSuper",
            grok2api_remote_app_key="",
            grok2api_upload_providers=["web"],
            grok2api_auto_add_remote=True,
            grok2api_auto_add_console=False,
        )
        import_calls = []

        with patch.object(account_outputs, "login_chenyme_admin", return_value="tok"), \
                patch.object(account_outputs, "import_sso_to_chenyme_web", side_effect=lambda *a, **k: import_calls.append(k) or True):
            ok = app.add_token_to_grok2api_remote_pool("sso=super123", email="b@example.com")

        self.assertTrue(ok)
        self.assertEqual(import_calls[0]["tier"], "super")

    def test_remote_pool_falls_back_to_admin_api_prefix_when_root_tokens_add_is_404(self):
        # 无 admin 密码时走 jiujiu532 app_key 路径
        self._configure(grok2api_admin_password="")
        calls = []

        def fake_post(url, **kwargs):
            calls.append((url, kwargs))
            if url == "https://grok.example.com/tokens/add":
                return DummyResponse(status_code=404)
            return DummyResponse({"status": "success", "count": 1})

        with patch.object(app, "http_post", side_effect=fake_post):
            ok = app.add_token_to_grok2api_remote_pool("sso=abc123", email="a@example.com")

        self.assertTrue(ok)
        self.assertEqual([url for url, _ in calls], [
            "https://grok.example.com/tokens/add",
            "https://grok.example.com/admin/api/tokens/add",
        ])
        self.assertEqual(calls[-1][1]["params"], {"app_key": "app-secret"})
        self.assertEqual(calls[-1][1]["json"], {
            "tokens": ["abc123"],
            "pool": "basic",
            "tags": ["auto-register", "a@example.com"],
        })

    def test_remote_pool_does_not_duplicate_admin_api_prefix_when_base_already_points_to_admin_api(self):
        self._configure(
            grok2api_remote_base="https://grok.example.com/admin/api",
            grok2api_pool_name="ssoSuper",
            grok2api_admin_password="",
        )
        calls = []

        def fake_post(url, **kwargs):
            calls.append((url, kwargs))
            return DummyResponse({"status": "success", "count": 1})

        with patch.object(app, "http_post", side_effect=fake_post):
            ok = app.add_token_to_grok2api_remote_pool("sso=super123", email="a@example.com")

        self.assertTrue(ok)
        self.assertEqual([url for url, _ in calls], [
            "https://grok.example.com/admin/api/tokens/add",
        ])
        self.assertEqual(calls[0][1]["json"]["pool"], "super")

    def test_remote_pool_full_save_fallback_requires_opt_in_and_uses_etag(self):
        self._configure(grok2api_allow_legacy_full_save=True, grok2api_admin_password="")
        get_calls = []
        post_calls = []

        def fake_post(url, **kwargs):
            post_calls.append((url, kwargs))
            if url.endswith("/tokens/add"):
                return DummyResponse(status_code=404)
            if url == "https://grok.example.com/admin/api/tokens":
                return DummyResponse({"status": "success"})
            return DummyResponse(status_code=404)

        def fake_get(url, **kwargs):
            get_calls.append((url, kwargs))
            if url == "https://grok.example.com/admin/api/tokens":
                return DummyResponse(
                    {"tokens": {"ssoBasic": []}},
                    headers={"ETag": '"version-7"'},
                )
            return DummyResponse(status_code=404)

        with patch.object(app, "http_post", side_effect=fake_post), \
                patch.object(app, "http_get", side_effect=fake_get):
            ok = app.add_token_to_grok2api_remote_pool("sso=fallback123", email="a@example.com")

        self.assertTrue(ok)
        self.assertEqual([url for url, _ in get_calls], [
            "https://grok.example.com/tokens",
            "https://grok.example.com/admin/api/tokens",
        ])
        self.assertEqual(post_calls[-1][0], "https://grok.example.com/admin/api/tokens")
        self.assertEqual(post_calls[-1][1]["headers"]["If-Match"], '"version-7"')
        self.assertEqual(post_calls[-1][1]["json"], {
            "ssoBasic": [{"token": "fallback123", "tags": ["auto-register"], "note": "a@example.com"}],
        })

    def test_remote_pool_legacy_fallback_is_disabled_by_default(self):
        self._configure(grok2api_admin_password="")
        with patch.object(app, "http_post", return_value=DummyResponse(status_code=404)), \
                patch.object(app, "http_get") as get_mock:
            with self.assertRaises(app.RemoteTokenCompatibilityError):
                app.add_token_to_grok2api_remote_pool("abc")
        get_mock.assert_not_called()

    def test_remote_pool_500_does_not_fallback(self):
        self._configure(grok2api_allow_legacy_full_save=True, grok2api_admin_password="")
        with patch.object(app, "http_post", return_value=DummyResponse(status_code=500, text="boom")), \
                patch.object(app, "http_get") as get_mock:
            with self.assertRaises(app.RemoteTokenRequestError):
                app.add_token_to_grok2api_remote_pool("abc")
        get_mock.assert_not_called()

    def test_remote_pool_legacy_fallback_rejects_missing_etag(self):
        self._configure(grok2api_allow_legacy_full_save=True, grok2api_admin_password="")

        def fake_post(url, **kwargs):
            if url.endswith("/tokens/add"):
                return DummyResponse(status_code=404)
            return DummyResponse({"status": "success"})

        def fake_get(url, **kwargs):
            if url.endswith("/tokens"):
                return DummyResponse({"tokens": {"ssoBasic": []}})
            return DummyResponse(status_code=404)

        with patch.object(app, "http_post", side_effect=fake_post), \
                patch.object(app, "http_get", side_effect=fake_get):
            with self.assertRaises(app.RemoteTokenCompatibilityError):
                app.add_token_to_grok2api_remote_pool("abc")

    def test_parse_chenyme_import_sse_complete_event(self):
        text = (
            ": connected\n\n"
            "event: progress\n"
            "data: {\"completed\":1,\"total\":1,\"phase\":\"importing\"}\n\n"
            "event: complete\n"
            "data: {\"created\":1,\"updated\":0,\"synced\":1,\"syncFailed\":0}\n\n"
        )
        parsed = app._parse_chenyme_import_sse(text)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["created"], 1)
        self.assertEqual(parsed["synced"], 1)

    def test_chenyme_missing_api_falls_back_to_tokens_add_when_app_key_present(self):
        self._configure(grok2api_admin_password="secret", grok2api_remote_app_key="app-secret")
        calls = []

        def fake_post(url, **kwargs):
            calls.append(url)
            return DummyResponse({"status": "success"})

        with patch.object(
            account_outputs,
            "login_chenyme_admin",
            side_effect=app.RemoteTokenCompatibilityError("no chenyme api"),
        ), patch.object(app, "http_post", side_effect=fake_post):
            ok = app.add_token_to_grok2api_remote_pool("sso=abc")

        self.assertTrue(ok)
        self.assertTrue(any(url.endswith("/tokens/add") for url in calls))


if __name__ == "__main__":
    unittest.main()
