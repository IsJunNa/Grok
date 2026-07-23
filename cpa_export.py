"""在注册成功后可选生成 CPA xAI OIDC 凭证并复制到热加载目录。"""
from dataclasses import dataclass
import importlib.util
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Optional

_ROOT = Path(__file__).resolve().parent
_DEFAULT_AUTH_DIR = _ROOT / "cpa_auths"


@dataclass(frozen=True)
class CpaExportSettings:
    enabled: bool
    auth_dir: Path
    hotload_dir: Optional[Path]
    copy_to_hotload: bool
    proxy: str
    headless: bool
    mint_timeout: float
    request_timeout: float
    poll_timeout: float
    base_url: str
    force_standalone: bool
    cookie_inject: bool
    tools_dir: str

    @classmethod
    def from_config(cls, config):
        cfg = dict(config or {})
        auth_dir = Path(cfg.get("cpa_auth_dir") or _DEFAULT_AUTH_DIR).expanduser()
        if not auth_dir.is_absolute():
            auth_dir = (_ROOT / auth_dir).resolve()
        hotload_value = str(cfg.get("cpa_hotload_dir") or "").strip()
        hotload_dir = Path(hotload_value).expanduser() if hotload_value else None
        if hotload_dir is not None and not hotload_dir.is_absolute():
            hotload_dir = (_ROOT / hotload_dir).resolve()
        return cls(
            enabled=bool(cfg.get("cpa_export_enabled", True)),
            auth_dir=auth_dir,
            hotload_dir=hotload_dir,
            copy_to_hotload=bool(cfg.get("cpa_copy_to_hotload", False)),
            proxy=str(cfg.get("cpa_proxy") or cfg.get("proxy") or "").strip(),
            headless=bool(cfg.get("cpa_headless", False)),
            mint_timeout=float(cfg.get("cpa_mint_timeout_sec") or 300),
            request_timeout=float(cfg.get("cpa_oidc_request_timeout_sec") or 15),
            poll_timeout=float(cfg.get("cpa_oidc_poll_timeout_sec") or 15),
            base_url=str(cfg.get("cpa_base_url") or "https://cli-chat-proxy.grok.com/v1").strip(),
            force_standalone=bool(cfg.get("cpa_force_standalone", True)),
            cookie_inject=bool(cfg.get("cpa_mint_cookie_inject", True)),
            tools_dir=str(cfg.get("api_reverse_tools") or "").strip(),
        )


def _load_mint_and_export(tools_dir=""):
    tools_value = str(tools_dir or "").strip()
    if not tools_value:
        from cpa_xai import mint_and_export
        return mint_and_export
    tools = Path(tools_value).expanduser().resolve()
    package = tools if tools.name == "cpa_xai" else tools / "cpa_xai"
    init_path = package / "__init__.py"
    if package.resolve() == (_ROOT / "cpa_xai").resolve():
        from cpa_xai import mint_and_export
        return mint_and_export
    if not init_path.is_file():
        raise ImportError("cpa_xai package not found under %s" % tools)
    module_name = "_external_cpa_xai_%s" % abs(hash(str(package)))
    spec = importlib.util.spec_from_file_location(
        module_name,
        str(init_path),
        submodule_search_locations=[str(package)],
    )
    if spec is None or spec.loader is None:
        raise ImportError("unable to load cpa_xai from %s" % package)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    return module.mint_and_export


def export_cookies_from_page(page):
    if page is None:
        return []
    cookies = None
    for getter in (
        lambda: page.cookies(all_domains=True, all_info=True),
        lambda: page.cookies(all_domains=True),
        lambda: page.cookies(),
    ):
        try:
            cookies = getter()
            if cookies:
                break
        except TypeError:
            continue
        except Exception:
            continue
    if not cookies:
        try:
            browser = getattr(page, "browser", None)
            if browser is not None:
                cookies = browser.cookies()
        except Exception:
            cookies = None
    return [item for item in cookies if isinstance(item, dict)] if isinstance(cookies, list) else []


def _normalize_result(result, email=""):
    value = dict(result or {})
    value.setdefault("ok", False)
    value.setdefault("skipped", False)
    value.setdefault("email", str(email or ""))
    value.setdefault("error", None)
    return value


def export_cpa_xai_for_account(email, password, page=None, cookies=None, sso=None,
                               config=None, log_callback=None, cancel_callback=None):
    settings = CpaExportSettings.from_config(config)
    log = log_callback or (lambda message: None)
    if not settings.enabled:
        return _normalize_result({"ok": False, "skipped": True, "reason": "disabled"}, email)
    try:
        mint_and_export = _load_mint_and_export(settings.tools_dir)
    except Exception as exc:
        log("[cpa] import cpa_xai failed: %s" % exc)
        return _normalize_result({"ok": False, "error": "import: %s" % exc}, email)

    use_cookies = cookies
    if use_cookies is None and settings.cookie_inject and page is not None:
        use_cookies = export_cookies_from_page(page)
    if not settings.cookie_inject:
        use_cookies = None
    elif sso:
        base = list(use_cookies) if isinstance(use_cookies, list) else []
        sso_value = str(sso).strip()
        for cookie_name in ("sso", "sso-rw"):
            for domain in (".x.ai", "accounts.x.ai", ".accounts.x.ai", "auth.x.ai", ".auth.x.ai", "grok.com", ".grok.com"):
                base.append({"name": cookie_name, "value": sso_value, "domain": domain,
                             "path": "/", "secure": True, "httpOnly": True})
        use_cookies = base

    settings.auth_dir.mkdir(parents=True, exist_ok=True)
    log("[cpa] mint OIDC for %s -> %s" % (email, settings.auth_dir))
    result = mint_and_export(
        email=email, password=password, auth_dir=settings.auth_dir,
        page=None if settings.force_standalone else page,
        proxy=settings.proxy or None, headless=settings.headless,
        base_url=settings.base_url, browser_timeout_sec=settings.mint_timeout,
        force_standalone=settings.force_standalone, cookies=use_cookies,
        reuse_browser=True, recycle_every=15,
        log=lambda message: log("[cpa] %s" % message), cancel=cancel_callback,
        request_timeout_sec=settings.request_timeout,
        poll_timeout_sec=settings.poll_timeout,
    )
    result = _normalize_result(result, email)
    if result.get("ok") and result.get("path") and settings.copy_to_hotload and settings.hotload_dir:
        try:
            settings.hotload_dir.mkdir(parents=True, exist_ok=True)
            source = Path(result["path"])
            target = settings.hotload_dir / source.name
            shutil.copy2(str(source), str(target))
            try:
                os.chmod(str(target), 0o600)
            except Exception:
                pass
            result["hotload_path"] = str(target)
            log("[cpa] hotload copy -> %s" % target)
        except Exception as exc:
            result["cpa_copy_error"] = str(exc)
            result["warning"] = True
            result["partial"] = True
            log("[cpa] hotload copy failed: %s" % exc)
    # Optional: upload OIDC into chenyme Grok Build pool.
    # Web / Console SSO 入池走 account_outputs；本路径只负责 Build 的 OAuth 文件。
    if result.get("ok") and result.get("path") and bool((config or {}).get("grok2api_auto_import_cpa", False)):
        try:
            imp = import_cpa_auth_to_grok2api(result["path"], config=config or {}, log_callback=log)
            result["grok2api_import"] = imp
            if not imp.get("ok") and not imp.get("skipped"):
                result["warning"] = True
                result["partial"] = True
        except Exception as exc:
            log("[cpa] grok2api Build import failed: %s" % exc)
            result["grok2api_import_error"] = str(exc)
            result["warning"] = True
            result["partial"] = True
    if not result.get("ok"):
        fail_path = settings.auth_dir / "cpa_auth_failed.txt"
        try:
            with open(str(fail_path), "a", encoding="utf-8") as handle:
                handle.write("%s----%s----%s\n" % (email, result.get("error") or "unknown", int(time.time())))
        except Exception as exc:
            log("[cpa] failed to persist failure record: %s" % exc)
    return result


def _grok2api_root(cfg):
    base = str(
        __import__("os").environ.get("GROK2API_BASE")
        or (cfg or {}).get("grok2api_remote_base")
        or ""
    ).strip().rstrip("/")
    if base.endswith("/admin/api"):
        base = base[: -len("/admin/api")]
    if base.endswith("/api/admin"):
        base = base[: -len("/api/admin")]
    if base.endswith("/dashboard"):
        base = base[: -len("/dashboard")]
    return base.rstrip("/")


def _parse_build_import_sse(text):
    """解析 Build 池 /accounts/import 的 SSE；成功时返回 ok=True。"""
    result = {
        "ok": False,
        "created": 0,
        "updated": 0,
        "synced": 0,
        "sync_failed": 0,
        "error": None,
        "completed": 0,
        "total": 0,
    }
    if not text:
        result["error"] = "empty response"
        return result
    event_name = ""
    for raw_line in str(text).splitlines():
        line = raw_line.strip("\r")
        if not line:
            event_name = ""
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip()
            continue
        if not line.startswith("data:"):
            continue
        raw = line[5:].strip()
        if not raw or raw == "[DONE]":
            continue
        try:
            data = json.loads(raw)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        if event_name == "error" or data.get("code") or data.get("error"):
            result["error"] = (
                data.get("message")
                or data.get("error")
                or data.get("code")
                or "import error"
            )
            result["ok"] = False
            return result
        if "completed" in data and "total" in data:
            try:
                result["completed"] = int(data.get("completed") or 0)
                result["total"] = int(data.get("total") or 0)
            except Exception:
                pass
        if event_name == "complete" or any(
            key in data for key in ("created", "updated", "Created", "Updated")
        ):
            for src, dst in (
                ("created", "created"),
                ("Created", "created"),
                ("updated", "updated"),
                ("Updated", "updated"),
                ("synced", "synced"),
                ("Synced", "synced"),
                ("syncFailed", "sync_failed"),
                ("SyncFailed", "sync_failed"),
            ):
                if src in data:
                    try:
                        result[dst] = int(data.get(src) or 0)
                    except Exception:
                        pass
            result["ok"] = True
    if (
        not result["ok"]
        and result["total"] > 0
        and result["completed"] >= result["total"]
        and not result["error"]
    ):
        result["ok"] = True
    if not result["ok"] and not result["error"]:
        result["error"] = "missing complete event"
    return result


def import_cpa_auth_to_grok2api(auth_path, config=None, log_callback=None):
    """上传 CPA xai-*.json OIDC 到 chenyme Grok Build 池。

    接口：``POST /api/admin/v1/accounts/import``（multipart ``files``）。

    Web / Console SSO 入池请走
    ``account_outputs.add_token_to_grok2api_remote_pool``，不要用本函数。

    仅在 ``grok2api_auto_import_cpa=true`` 时调用。
    """
    import os
    from pathlib import Path as _Path

    cfg = config or {}
    log = log_callback or (lambda m: print(m, flush=True))
    base = _grok2api_root(cfg)
    username = str(
        os.environ.get("GROK2API_ADMIN_USER")
        or cfg.get("grok2api_admin_username")
        or "admin"
    ).strip()
    password = str(
        os.environ.get("GROK2API_ADMIN_PASSWORD")
        or cfg.get("grok2api_admin_password")
        or ""
    ).strip()
    path = _Path(auth_path).expanduser()
    if not path.is_file():
        return {"ok": False, "error": "auth file missing: %s" % path}
    if not base:
        log("[cpa] Build import skipped: grok2api_remote_base empty")
        return {"ok": False, "skipped": True, "reason": "no_base"}
    if not password:
        log("[cpa] Build import skipped: grok2api_admin_password empty")
        return {"ok": False, "skipped": True, "reason": "no_password"}

    # Build 池需要 OAuth access/refresh；缺少则不是 CPA 凭证。
    try:
        auth_payload = path.read_text(encoding="utf-8")
        if '"access_token"' not in auth_payload or '"refresh_token"' not in auth_payload:
            log("[cpa] Build import skipped: not an OAuth credential file: %s" % path.name)
            return {
                "ok": False,
                "skipped": True,
                "reason": "not_oauth_credential",
                "file": str(path),
                "base": base,
            }
    except Exception as exc:
        return {"ok": False, "error": "read auth file failed: %s" % exc, "file": str(path)}

    from curl_cffi import CurlMime, requests as crequests

    log("[cpa] Build import login %s user=%s" % (base, username))
    resp = crequests.post(
        "%s/api/admin/v1/auth/login" % base,
        json={"username": username, "password": password},
        impersonate="chrome",
        timeout=20,
        proxies={},
    )
    if resp.status_code in (404, 405):
        log(
            "[cpa] Build import unsupported on this deployment "
            "(no /api/admin/v1/auth/login)."
        )
        return {
            "ok": False,
            "skipped": True,
            "reason": "chenyme_api_missing",
            "status": resp.status_code,
            "base": base,
            "file": str(path),
        }
    resp.raise_for_status()
    data = resp.json()
    node = data.get("data") if isinstance(data, dict) else None
    tokens = None
    if isinstance(node, dict):
        tokens = node.get("tokens") or node
    if tokens is None and isinstance(data, dict):
        tokens = data.get("tokens") or data
    access = None
    if isinstance(tokens, dict):
        access = tokens.get("accessToken") or tokens.get("access_token") or tokens.get("token")
    if not access:
        raise RuntimeError("grok2api login missing accessToken: %s" % str(data)[:200])

    headers = {
        "Authorization": "Bearer %s" % access,
        "Accept": "text/event-stream, application/json",
    }
    content = path.read_bytes()
    mp = CurlMime()
    try:
        # 前端 accounts-page 使用 FormData 字段名 files（可多文件）
        mp.addpart(
            name="files",
            filename=path.name,
            content_type="application/json",
            data=content,
        )
        resp2 = crequests.post(
            "%s/api/admin/v1/accounts/import" % base,
            headers=headers,
            multipart=mp,
            impersonate="chrome",
            timeout=120,
            proxies={},
        )
    finally:
        try:
            mp.close()
        except Exception:
            pass

    body = resp2.text or ""
    status = int(getattr(resp2, "status_code", 0) or 0)
    if status >= 400:
        ok = False
        error = body[:300]
    elif body.lstrip().startswith("{") and (
        "\"error\"" in body or "invalidAuthFile" in body
    ):
        ok = False
        error = body[:300]
    else:
        parsed = _parse_build_import_sse(body)
        ok = bool(parsed.get("ok"))
        error = parsed.get("error")
        if ok:
            log(
                "[cpa] Build import OK -> %s file=%s created=%s updated=%s"
                % (
                    base,
                    path.name,
                    parsed.get("created", 0),
                    parsed.get("updated", 0),
                )
            )
            return {
                "ok": True,
                "status": status,
                "base": base,
                "file": str(path),
                "created": parsed.get("created", 0),
                "updated": parsed.get("updated", 0),
                "synced": parsed.get("synced", 0),
                "sync_failed": parsed.get("sync_failed", 0),
                "body": body[:500],
            }
    log("[cpa] Build import FAIL status=%s body=%s" % (status, (error or body)[:300]))
    return {
        "ok": False,
        "status": status,
        "base": base,
        "file": str(path),
        "error": error or "import failed",
        "body": body[:500],
    }

