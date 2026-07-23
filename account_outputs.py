"""负责账号结果、pending 恢复以及 grok2api token 池的安全持久化。"""
import json
import os
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime, timezone

from filelock import FileLock


def append_account_line(path, email, password, sso):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{email}----{password}----{sso}\n")
        handle.flush()
        os.fsync(handle.fileno())


def save_mail_credential(base_dir, email, credential):
    path = os.path.join(base_dir, "mail_credentials.txt")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{email}\t{credential}\n")
        handle.flush()
        os.fsync(handle.fileno())
    return True


def queue_unsaved_account(path, payload, error):
    pending_path = path + ".pending.jsonl"
    record = dict(payload)
    record["save_error"] = str(error)
    record["queued_at"] = datetime.now(timezone.utc).isoformat()
    with open(pending_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(pending_path, 0o600)
    except Exception:
        pass
    return True


def _existing_account_keys(target_path):
    keys = set()
    if not os.path.isfile(target_path):
        return keys
    with open(target_path, "r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            parts = raw_line.rstrip("\n").split("----", 2)
            if len(parts) == 3:
                keys.add((parts[0].strip(), parts[2].strip()))
    return keys


def retry_pending_file(pending_path, output_path=None, log_callback=None):
    logger = log_callback or (lambda message: None)
    pending_path = os.path.realpath(os.path.abspath(os.path.expanduser(str(pending_path))))
    if not os.path.isfile(pending_path):
        raise FileNotFoundError(f"pending 文件不存在: {pending_path}")
    suffix = ".pending.jsonl"
    if output_path:
        target_path = os.path.realpath(os.path.abspath(os.path.expanduser(str(output_path))))
    elif pending_path.endswith(suffix):
        target_path = os.path.realpath(pending_path[:-len(suffix)])
    else:
        target_path = os.path.realpath(pending_path + ".recovered.txt")
    if os.path.normcase(pending_path) == os.path.normcase(target_path):
        raise ValueError("pending 输入文件与输出文件不能是同一个文件")

    lock_paths = sorted(
        {pending_path + ".lock", target_path + ".lock"},
        key=lambda value: os.path.normcase(os.path.abspath(value)),
    )
    with ExitStack() as stack:
        for lock_path in lock_paths:
            stack.enter_context(FileLock(lock_path, timeout=30))
        if not os.path.isfile(pending_path):
            return {"restored": 0, "remaining": 0, "output_path": target_path}
        with open(pending_path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        existing = _existing_account_keys(target_path)
        unresolved = []
        restored = 0
        for line_number, raw_line in enumerate(lines, 1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
                if not isinstance(record, dict):
                    raise ValueError("record must be a JSON object")
                email = str(record.get("email") or "").strip()
                password = str(record.get("password") or "")
                sso = str(record.get("sso") or "").strip()
                if not email or not sso:
                    raise ValueError("record missing email or sso")
                key = (email, sso)
                if key not in existing:
                    append_account_line(target_path, email, password, sso)
                    existing.add(key)
                restored += 1
                logger(f"[+] 已恢复 pending 账号: {email}")
            except Exception as exc:
                unresolved.append(raw_line if raw_line.endswith("\n") else raw_line + "\n")
                logger(f"[!] pending 第 {line_number} 行恢复失败: {exc}")

        directory = os.path.dirname(pending_path) or "."
        fd, temp_path = tempfile.mkstemp(prefix=".pending-retry-", suffix=".jsonl.tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.writelines(unresolved)
                handle.flush()
                os.fsync(handle.fileno())
            if unresolved:
                os.replace(temp_path, pending_path)
                temp_path = None
                try:
                    os.chmod(pending_path, 0o600)
                except Exception:
                    pass
            else:
                os.unlink(temp_path)
                temp_path = None
                try:
                    os.unlink(pending_path)
                except FileNotFoundError:
                    pass
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)
        return {"restored": restored, "remaining": len(unresolved), "output_path": target_path}


# Token-pool runtime dependencies are injected by the application adapter.
config = {}
_http_get = None
_http_post = None
_log_exception = None
_remote_compat_error = RuntimeError
_remote_request_error = RuntimeError


def configure_token_runtime(config_ref, http_get, http_post, log_exception,
                            compatibility_error=RuntimeError, request_error=RuntimeError):
    global config, _http_get, _http_post, _log_exception
    global _remote_compat_error, _remote_request_error
    config = config_ref
    _http_get = http_get
    _http_post = http_post
    _log_exception = log_exception
    _remote_compat_error = compatibility_error
    _remote_request_error = request_error
    globals()["http_get"] = http_get
    globals()["http_post"] = http_post
    globals()["log_exception"] = log_exception
    globals()["RemoteTokenCompatibilityError"] = compatibility_error
    globals()["RemoteTokenRequestError"] = request_error


def resolve_grok2api_local_token_file():
    configured = str(config.get("grok2api_local_token_file", "") or "").strip()
    if configured:
        return configured
    return os.path.join(os.path.dirname(__file__), "token.json")

def _normalize_sso_token(raw_token):
    token = str(raw_token or "").strip()
    if token.startswith("sso="):
        token = token[4:]
    return token

def add_token_to_grok2api_local_pool(raw_token, email="", log_callback=None):
    token = _normalize_sso_token(raw_token)
    if not token:
        return False
    token_file = os.path.abspath(resolve_grok2api_local_token_file())
    pool_name = str(config.get("grok2api_pool_name", "ssoBasic") or "ssoBasic").strip() or "ssoBasic"
    parent = os.path.dirname(token_file)
    os.makedirs(parent, exist_ok=True)
    lock_path = token_file + ".lock"
    try:
        with open(lock_path, "a", encoding="utf-8"):
            pass
        os.chmod(lock_path, 0o600)
    except Exception:
        pass
    try:
        from filelock import FileLock
    except Exception as exc:
        raise RuntimeError(f"filelock 依赖不可用，拒绝非原子写入 token 池: {exc}")
    with FileLock(lock_path, timeout=30):
        data = {}
        if os.path.exists(token_file):
            try:
                with open(token_file, "r", encoding="utf-8") as f:
                    data = json.load(f) or {}
            except Exception as exc:
                broken_path = token_file + f".broken-{int(time.time())}"
                try:
                    os.replace(token_file, broken_path)
                except Exception:
                    broken_path = token_file
                raise RuntimeError(f"本地 token 文件 JSON 解析失败，已停止写入以避免覆盖: {broken_path}: {exc}")
        if not isinstance(data, dict):
            raise RuntimeError("本地 token 文件根节点不是 JSON object，拒绝覆盖")
        pool = data.get(pool_name)
        if pool is None:
            pool = []
        elif not isinstance(pool, list):
            raise RuntimeError(f"本地 token 池 {pool_name} 不是列表，拒绝覆盖")
        existing = set()
        for item in pool:
            if isinstance(item, str):
                existing.add(_normalize_sso_token(item))
            elif isinstance(item, dict):
                existing.add(_normalize_sso_token(item.get("token", "")))
        if token in existing:
            if log_callback:
                log_callback(f"[*] grok2api 本地池已存在 token: {pool_name}")
            return True
        pool.append({"token": token, "tags": ["auto-register"], "note": email})
        data[pool_name] = pool
        if os.path.exists(token_file):
            backup_path = token_file + ".bak"
            try:
                with open(token_file, "rb") as src, open(backup_path, "wb") as dst:
                    dst.write(src.read())
                    dst.flush()
                    os.fsync(dst.fileno())
                try:
                    os.chmod(backup_path, 0o600)
                except Exception:
                    pass
            except Exception as exc:
                raise RuntimeError(f"创建本地 token 备份失败，拒绝继续写入: {exc}")
        fd, temp_path = tempfile.mkstemp(prefix=".token-", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(temp_path, 0o600)
            except Exception:
                pass
            os.replace(temp_path, token_file)
            temp_path = None
            try:
                os.chmod(token_file, 0o600)
            except Exception:
                pass
        finally:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.unlink(temp_path)
                except Exception:
                    pass
    if log_callback:
        log_callback(f"[+] 已写入 grok2api 本地池: {pool_name} ({token_file})")
    return True

def get_grok2api_remote_api_bases(base):
    """生成旧版/jiujiu532 管理 API 候选根路径。

    参数:
      - base str: 用户配置的 grok2api 远端地址

    返回:
      - list[str]: 依次尝试的管理 API 根路径
    """
    normalized = str(base or "").strip().rstrip("/")
    if not normalized:
        return []
    lower = normalized.lower()
    candidates = [normalized]
    if lower.endswith("/admin/api"):
        return candidates
    if lower.endswith("/admin"):
        candidates.append(f"{normalized}/api")
    else:
        candidates.append(f"{normalized}/admin/api")
    seen = set()
    unique = []
    for item in candidates:
        if item not in seen:
            unique.append(item)
            seen.add(item)
    return unique


def get_grok2api_site_root(base):
    """规范化 chenyme/grok2api 站点根地址（去掉 /admin/api 等后缀）。"""
    normalized = str(base or "").strip().rstrip("/")
    if not normalized:
        return ""
    lower = normalized.lower()
    for suffix in ("/admin/api", "/api/admin/v1", "/api/admin", "/dashboard", "/admin"):
        if lower.endswith(suffix):
            normalized = normalized[: -len(suffix)].rstrip("/")
            lower = normalized.lower()
    return normalized


def _pool_name_to_web_tier(pool_name):
    name = str(pool_name or "ssoBasic").strip() or "ssoBasic"
    return {"ssoBasic": "basic", "ssoSuper": "super"}.get(name, "auto")


def _extract_chenyme_access_token(payload):
    if not isinstance(payload, dict):
        return None
    node = payload.get("data") if "data" in payload else payload
    tokens = None
    if isinstance(node, dict):
        tokens = node.get("tokens") or node
    if tokens is None:
        tokens = payload.get("tokens") or payload
    if isinstance(tokens, dict):
        return (
            tokens.get("accessToken")
            or tokens.get("access_token")
            or tokens.get("token")
        )
    if isinstance(node, dict):
        return node.get("accessToken") or node.get("access_token") or node.get("token")
    return None


def _parse_chenyme_import_sse(text):
    """解析 /accounts/web/import 的 SSE 响应。

    返回:
      dict: {ok, created, updated, synced, sync_failed, error, completed, total}
    """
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
    if not result["ok"] and result["total"] > 0 and result["completed"] >= result["total"] and not result["error"]:
        # 部分部署只推 progress，不推 complete；进度跑满且无错误时视为成功。
        result["ok"] = True
    if not result["ok"] and not result["error"]:
        result["error"] = "missing complete event"
    return result


def _chenyme_request(method, url, *, headers=None, json_body=None, multipart=None, timeout=60):
    """对 chenyme 管理端发起请求（chrome 指纹，默认直连避开 CF 1010）。"""
    try:
        from curl_cffi import requests as crequests
    except Exception as exc:
        raise RemoteTokenRequestError(f"curl_cffi 不可用，无法访问 chenyme 管理 API: {exc}") from exc

    kwargs = {
        "headers": headers or {},
        "timeout": timeout,
        "impersonate": "chrome",
        "proxies": {},
    }
    if json_body is not None:
        kwargs["json"] = json_body
    if multipart is not None:
        kwargs["multipart"] = multipart
    verb = str(method or "GET").strip().upper() or "GET"
    # curl_cffi 对 PATCH/DELETE 等走 request；POST 的 multipart 仍用专用 post
    if verb == "POST":
        request_fn = crequests.post
    elif verb == "GET":
        request_fn = crequests.get
    elif hasattr(crequests, verb.lower()):
        request_fn = getattr(crequests, verb.lower())
    else:
        def request_fn(target, **opts):
            return crequests.request(verb, target, **opts)
    try:
        return request_fn(url, **kwargs)
    except Exception as exc:
        raise RemoteTokenRequestError(f"chenyme 请求失败: {url}: {exc}") from exc


def login_chenyme_admin(base, username, password, log_callback=None):
    """登录 chenyme/grok2api 管理后台，返回 accessToken。"""
    root = get_grok2api_site_root(base)
    user = str(username or "").strip() or "admin"
    pwd = str(password or "").strip()
    if not root:
        raise RemoteTokenRequestError("grok2api 远端未配置 base")
    if not pwd:
        raise RemoteTokenRequestError("grok2api 未配置 admin 密码")
    endpoint = f"{root}/api/admin/v1/auth/login"
    response = _chenyme_request(
        "POST",
        endpoint,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        json_body={"username": user, "password": pwd},
        timeout=30,
    )
    status = int(getattr(response, "status_code", 0) or 0)
    body = str(getattr(response, "text", "") or "")
    if status in (404, 405):
        raise RemoteTokenCompatibilityError(
            f"站点不像 chenyme/grok2api（缺少 {endpoint}）: HTTP {status}"
        )
    if status == 401:
        raise RemoteTokenRequestError("chenyme 管理员账号或密码错误")
    if not 200 <= status < 300:
        raise RemoteTokenRequestError(
            f"chenyme 登录失败: HTTP {status}: {body[:300]}"
        )
    try:
        payload = response.json()
    except Exception as exc:
        raise RemoteTokenRequestError(f"chenyme 登录响应不是 JSON: {exc}") from exc
    access = _extract_chenyme_access_token(payload)
    if not access:
        raise RemoteTokenRequestError(
            f"chenyme 登录响应缺少 accessToken: {str(payload)[:200]}"
        )
    if log_callback:
        log_callback(f"[*] chenyme 管理登录成功: {root} user={user}")
    return access


def _import_sso_multipart(base, access_token, *, endpoint_path, filename, document,
                          pool_label, log_callback=None):
    """把 SSO 凭证 JSON 以 multipart files 上传到 chenyme 指定 import 接口。"""
    from curl_cffi import CurlMime

    root = get_grok2api_site_root(base)
    if not root or not access_token:
        return False
    content = (json.dumps(document, ensure_ascii=False) + "\n").encode("utf-8")
    endpoint = f"{root}{endpoint_path}"
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "text/event-stream, application/json",
    }
    mp = CurlMime()
    try:
        mp.addpart(
            name="files",
            filename=filename,
            content_type="application/json",
            data=content,
        )
        response = _chenyme_request(
            "POST",
            endpoint,
            headers=headers,
            multipart=mp,
            timeout=120,
        )
    finally:
        try:
            mp.close()
        except Exception:
            pass

    status = int(getattr(response, "status_code", 0) or 0)
    body = str(getattr(response, "text", "") or "")
    if status in (404, 405):
        raise RemoteTokenCompatibilityError(
            f"站点不支持 chenyme {pool_label} import（{endpoint}）: HTTP {status}"
        )
    if status == 401:
        raise RemoteTokenRequestError("chenyme 管理 token 已失效，请检查 admin 密码")
    if not 200 <= status < 300:
        raise RemoteTokenRequestError(
            f"chenyme {pool_label} import 失败: HTTP {status}: {body[:300]}"
        )

    stripped = body.lstrip()
    if stripped.startswith("{") and ("\"error\"" in stripped or "invalidAuthFile" in stripped):
        raise RemoteTokenRequestError(f"chenyme {pool_label} import 拒绝: {body[:300]}")

    parsed = _parse_chenyme_import_sse(body)
    if not parsed.get("ok"):
        raise RemoteTokenRequestError(
            f"chenyme {pool_label} import 未完成: {parsed.get('error') or body[:300]}"
        )
    if log_callback:
        log_callback(
            f"[+] 已写入 chenyme {pool_label} 池: "
            f"created={parsed.get('created', 0)} updated={parsed.get('updated', 0)} "
            f"({endpoint})"
        )
    return True


def import_sso_to_chenyme_web(base, access_token, raw_token, email="", tier="auto", log_callback=None):
    """把单个 SSO token 导入 chenyme Grok Web 账号池。"""
    token = _normalize_sso_token(raw_token)
    if not token:
        return False
    email_tag = str(email or "").strip()
    web_tier = str(tier or "auto").strip().lower() or "auto"
    if web_tier not in {"auto", "basic", "super", "heavy"}:
        web_tier = "auto"
    account = {
        "name": email_tag or "Grok Web auto-register",
        "sso_token": token,
        "tier": web_tier,
    }
    if email_tag:
        account["email"] = email_tag
    document = {
        "provider": "grok_web",
        "accounts": [account],
    }
    return _import_sso_multipart(
        base,
        access_token,
        endpoint_path="/api/admin/v1/accounts/web/import",
        filename="grok-web-sso.json",
        document=document,
        pool_label="Grok Web",
        log_callback=log_callback,
    )


def import_sso_to_chenyme_console(base, access_token, raw_token, email="", log_callback=None):
    """把单个 SSO token 导入 chenyme Grok Console 账号池。"""
    token = _normalize_sso_token(raw_token)
    if not token:
        return False
    email_tag = str(email or "").strip()
    account = {
        "name": email_tag or "Grok Console auto-register",
        "sso_token": token,
    }
    if email_tag:
        account["email"] = email_tag
    document = {
        "provider": "grok_console",
        "accounts": [account],
    }
    return _import_sso_multipart(
        base,
        access_token,
        endpoint_path="/api/admin/v1/accounts/console/import",
        filename="grok-console-sso.json",
        document=document,
        pool_label="Grok Console",
        log_callback=log_callback,
    )


def _selected_upload_providers():
    """返回当前启用的远端上传类型集合：build / web / console。"""
    raw = config.get("grok2api_upload_providers")
    if isinstance(raw, (list, tuple, set)):
        return {str(item).strip().lower() for item in raw if str(item).strip()}
    selected = set()
    if bool(config.get("grok2api_auto_import_cpa", False)):
        selected.add("build")
    if bool(config.get("grok2api_auto_add_remote", False)):
        selected.add("web")
    if bool(config.get("grok2api_auto_add_console", False)):
        selected.add("console")
    return selected


def add_token_to_grok2api_remote_pool(raw_token, email="", log_callback=None):
    """把注册得到的 SSO token 写入远端 grok2api（Web / Console）。

    由 ``grok2api_upload_providers`` 控制：
      - web     → POST /api/admin/v1/accounts/web/import
      - console → POST /api/admin/v1/accounts/console/import

    Build 池走 CPA OAuth 文件导入，不在此函数处理。

    若未配置 admin 密码，则回退 jiujiu532 风格：
      POST {base}/admin/api/tokens/add?app_key=...
    """
    token = _normalize_sso_token(raw_token)
    if not token:
        return False
    providers = _selected_upload_providers()
    add_web = "web" in providers
    add_console = "console" in providers
    if not add_web and not add_console:
        if log_callback:
            log_callback("[*] 未勾选 Grok Web / Console，跳过 SSO 远端入池")
        return True
    base = str(config.get("grok2api_remote_base", "") or "").strip().rstrip("/")
    app_key = str(config.get("grok2api_remote_app_key", "") or "").strip()
    admin_user = str(config.get("grok2api_admin_username", "") or "admin").strip() or "admin"
    admin_pass = str(config.get("grok2api_admin_password", "") or "").strip()
    pool_name = str(config.get("grok2api_pool_name", "ssoBasic") or "ssoBasic").strip()
    if not base:
        raise RemoteTokenRequestError("grok2api 远端未配置 base")
    if not admin_pass and not app_key:
        raise RemoteTokenRequestError(
            "grok2api 远端未配置认证信息：需要 grok2api_admin_password（chenyme）"
            " 或 grok2api_remote_app_key（jiujiu532）"
        )

    # 1) chenyme/grok2api（如 https://grok-api.zhujump.com）
    if admin_pass:
        try:
            access = login_chenyme_admin(
                base, admin_user, admin_pass, log_callback=log_callback
            )
            if add_web:
                web_ok = bool(
                    import_sso_to_chenyme_web(
                        base,
                        access,
                        token,
                        email=email,
                        tier=_pool_name_to_web_tier(pool_name),
                        log_callback=log_callback,
                    )
                )
                if not web_ok:
                    return False
            if add_console:
                console_ok = bool(
                    import_sso_to_chenyme_console(
                        base,
                        access,
                        token,
                        email=email,
                        log_callback=log_callback,
                    )
                )
                if not console_ok:
                    return False
            return True
        except RemoteTokenCompatibilityError as exc:
            if not app_key or not add_web:
                raise
            if log_callback:
                log_callback(f"[*] chenyme 管理 API 不可用，回退 tokens/add: {exc}")
        # RemoteTokenRequestError（密码错误等）不吞掉，直接抛出

    # 2) jiujiu532 / 旧版 app_key 增量入池（仅 Web 语义）
    if not add_web:
        raise RemoteTokenRequestError(
            "Grok Console 入池需要 chenyme admin 密码；当前仅配置了 app_key"
        )
    if not app_key:
        raise RemoteTokenRequestError("grok2api 远端未配置 app_key，且 chenyme 入池失败")
    headers = {"Content-Type": "application/json"}
    query = {"app_key": app_key}
    remote_pool = {"ssoBasic": "basic", "ssoSuper": "super"}.get(pool_name, "basic")
    api_bases = get_grok2api_remote_api_bases(base)
    incompatible = []
    tags = ["auto-register"]
    email_tag = str(email or "").strip()
    if email_tag:
        tags.append(email_tag)
    add_payload = {"tokens": [token], "pool": remote_pool, "tags": tags}
    for api_base in api_bases:
        endpoint = f"{api_base}/tokens/add"
        try:
            response = http_post(endpoint, headers=headers, params=query, json=add_payload, timeout=30)
        except Exception as exc:
            raise RemoteTokenRequestError(f"远端 /tokens/add 网络请求失败: {endpoint}: {exc}") from exc
        status = int(getattr(response, "status_code", 0) or 0)
        if 200 <= status < 300:
            if log_callback:
                log_callback(f"[+] 已写入 grok2api 远端池: {pool_name} ({endpoint})")
            return True
        if status in (404, 405):
            incompatible.append(f"{endpoint}: HTTP {status}")
            continue
        body = str(getattr(response, "text", "") or "")[:300]
        raise RemoteTokenRequestError(f"远端 /tokens/add 请求失败，不允许全量回退: {endpoint}: HTTP {status}: {body}")
    if not bool(config.get("grok2api_allow_legacy_full_save", False)):
        raise RemoteTokenCompatibilityError(
            "/tokens/add 不受支持，旧版全量保存默认禁用以避免并发覆盖: " + "; ".join(incompatible)
        )
    current = None
    fallback_base = None
    etag = None
    load_errors = []
    for api_base in api_bases or [base]:
        endpoint = f"{api_base}/tokens"
        try:
            response = http_get(endpoint, headers=headers, params=query, timeout=20)
        except Exception as exc:
            raise RemoteTokenRequestError(f"旧版远端池读取网络失败: {endpoint}: {exc}") from exc
        status = int(getattr(response, "status_code", 0) or 0)
        if status != 200:
            load_errors.append(f"{endpoint}: HTTP {status}")
            continue
        payload = response.json()
        candidate = payload.get("tokens") if isinstance(payload, dict) and "tokens" in payload else payload
        if not isinstance(candidate, dict):
            load_errors.append(f"{endpoint}: unexpected payload")
            continue
        current = candidate
        fallback_base = api_base
        response_headers = getattr(response, "headers", {}) or {}
        etag = response_headers.get("ETag") or response_headers.get("etag")
        break
    if current is None or fallback_base is None:
        raise RemoteTokenRequestError("无法安全读取旧版远端 token 池: " + "; ".join(load_errors))
    pool = current.get(pool_name)
    if pool is None:
        pool = []
    elif not isinstance(pool, list):
        raise RemoteTokenRequestError(f"远端 token 池 {pool_name} 不是列表，拒绝全量覆盖")
    existing = {
        _normalize_sso_token(item if isinstance(item, str) else item.get("token", ""))
        for item in pool if isinstance(item, (str, dict))
    }
    if token not in existing:
        pool.append({"token": token, "tags": ["auto-register"], "note": email})
    current[pool_name] = pool
    if not etag:
        raise RemoteTokenCompatibilityError(
            "旧版远端接口未提供 ETag，无法保证并发安全，已拒绝全量保存"
        )
    save_headers = dict(headers)
    save_headers["If-Match"] = etag
    endpoint = f"{fallback_base}/tokens"
    try:
        response = http_post(endpoint, headers=save_headers, params=query, json=current, timeout=30)
    except Exception as exc:
        raise RemoteTokenRequestError(f"旧版远端池保存网络失败: {endpoint}: {exc}") from exc
    status = int(getattr(response, "status_code", 0) or 0)
    if not 200 <= status < 300:
        raise RemoteTokenRequestError(f"旧版远端池保存失败: {endpoint}: HTTP {status}")
    if log_callback:
        log_callback(f"[+] 已写入 grok2api 远端池（旧版兼容）: {pool_name} ({endpoint})")
    return True

def add_token_to_grok2api_pools(raw_token, email="", log_callback=None):
    providers = _selected_upload_providers()
    remote_enabled = bool(providers & {"web", "console"})
    result = {
        "local": {"enabled": bool(config.get("grok2api_auto_add_local", False)), "ok": None, "error": None},
        "remote": {"enabled": remote_enabled, "ok": None, "error": None},
    }
    if result["local"]["enabled"]:
        try:
            result["local"]["ok"] = bool(add_token_to_grok2api_local_pool(raw_token, email=email, log_callback=log_callback))
        except Exception as exc:
            result["local"]["ok"] = False
            result["local"]["error"] = log_exception("写入 grok2api 本地池失败", exc, log_callback)
    if result["remote"]["enabled"]:
        try:
            result["remote"]["ok"] = bool(add_token_to_grok2api_remote_pool(raw_token, email=email, log_callback=log_callback))
        except Exception as exc:
            result["remote"]["ok"] = False
            result["remote"]["error"] = log_exception("写入 grok2api 远端池失败", exc, log_callback)
    return result


# ---------------------------------------------------------------------------
# chenyme/grok2api：上游 403 时自动禁用账号，避免坏号继续被调度
# ---------------------------------------------------------------------------

# 视为「权限/凭证类 403」的错误码与响应片段；命中后禁用该号
_UPSTREAM_403_ERROR_MARKERS = (
    "permission-denied",
    "access to the chat endpoint is denied",
    "update the permissions",
    "correct credentials",
)


def _chenyme_admin_auth(log_callback=None):
    """返回 (site_root, access_token)。"""
    base = str(config.get("grok2api_remote_base", "") or "").strip()
    root = get_grok2api_site_root(base)
    if not root:
        raise RemoteTokenRequestError("grok2api 远端未配置 base")
    admin_user = str(config.get("grok2api_admin_username", "") or "admin").strip() or "admin"
    admin_pass = str(config.get("grok2api_admin_password", "") or "").strip()
    if not admin_pass:
        raise RemoteTokenRequestError("禁用 403 账号需要配置 grok2api_admin_password")
    access = login_chenyme_admin(root, admin_user, admin_pass, log_callback=log_callback)
    return root, access


def _chenyme_json(method, url, *, access_token, json_body=None, timeout=30):
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
    }
    if json_body is not None:
        headers["Content-Type"] = "application/json"
    response = _chenyme_request(
        method,
        url,
        headers=headers,
        json_body=json_body,
        timeout=timeout,
    )
    status = int(getattr(response, "status_code", 0) or 0)
    body = str(getattr(response, "text", "") or "")
    if not 200 <= status < 300:
        raise RemoteTokenRequestError(f"chenyme 请求失败 {method} {url}: HTTP {status}: {body[:300]}")
    if not body.strip():
        return {}
    try:
        return response.json()
    except Exception as exc:
        raise RemoteTokenRequestError(f"chenyme 响应不是 JSON: {url}: {exc}") from exc


def _response_looks_like_permission_403(audit_item, attempts=None):
    """判断审计记录是否属于「聊天权限 403」，应禁用该号。"""
    status = int(audit_item.get("statusCode") or 0)
    if status != 403:
        return False
    chunks = [
        str(audit_item.get("errorCode") or ""),
        str(audit_item.get("error") or ""),
        str(audit_item.get("message") or ""),
    ]
    for attempt in attempts or []:
        if not isinstance(attempt, dict):
            continue
        chunks.append(str(attempt.get("responseBody") or ""))
        chunks.append(str(attempt.get("upstreamStatus") or ""))
        try:
            if int(attempt.get("upstreamStatusCode") or 0) == 403:
                chunks.append("permission-denied")
        except Exception:
            pass
    blob = " ".join(chunks).lower()
    # 无正文时：operation 为 responses/chat 且 status 403 也按权限失败处理
    if any(marker in blob for marker in _UPSTREAM_403_ERROR_MARKERS):
        return True
    operation = str(audit_item.get("operation") or "").strip().lower()
    return operation in {"responses", "chat", "completions", "messages"}


def list_chenyme_request_audits(
    *,
    access_token=None,
    root=None,
    status_code=403,
    page_size=50,
    max_pages=20,
    since_id=None,
    log_callback=None,
):
    """分页拉取 request-audits。since_id 用于只处理更新的记录。"""
    if not root or not access_token:
        root, access_token = _chenyme_admin_auth(log_callback=log_callback)
    items = []
    page = 1
    page_size = max(1, min(int(page_size or 50), 100))
    max_pages = max(1, int(max_pages or 20))
    while page <= max_pages:
        params = [f"page={page}", f"pageSize={page_size}"]
        if status_code is not None:
            params.append(f"statusCode={int(status_code)}")
        endpoint = f"{root}/api/admin/v1/request-audits?{'&'.join(params)}"
        payload = _chenyme_json("GET", endpoint, access_token=access_token, timeout=30)
        data = payload.get("data") if isinstance(payload, dict) else None
        batch = []
        if isinstance(data, dict):
            batch = data.get("items") or []
        elif isinstance(payload, dict):
            batch = payload.get("items") or []
        if not isinstance(batch, list) or not batch:
            break
        stop = False
        for item in batch:
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or "").strip()
            if since_id is not None and item_id:
                try:
                    if int(item_id) <= int(since_id):
                        stop = True
                        break
                except Exception:
                    pass
            items.append(item)
        if stop or len(batch) < page_size:
            break
        page += 1
    return items


def get_chenyme_request_audit_detail(audit_id, *, access_token=None, root=None, log_callback=None):
    if not root or not access_token:
        root, access_token = _chenyme_admin_auth(log_callback=log_callback)
    audit_id = str(audit_id or "").strip()
    if not audit_id:
        return None
    endpoint = f"{root}/api/admin/v1/request-audits/{audit_id}"
    payload = _chenyme_json("GET", endpoint, access_token=access_token, timeout=30)
    data = payload.get("data") if isinstance(payload, dict) else None
    return data if isinstance(data, dict) else None


def collect_chenyme_403_accounts(
    *,
    max_pages=10,
    page_size=50,
    since_id=None,
    fetch_detail=True,
    log_callback=None,
):
    """从审计中收集应禁用的账号 id/email。

    返回:
      {
        "accounts": {account_id: {"id", "email", "provider", "audit_ids"}},
        "latest_audit_id": str|None,
        "scanned": int,
      }
    """
    root, access = _chenyme_admin_auth(log_callback=log_callback)
    audits = list_chenyme_request_audits(
        access_token=access,
        root=root,
        status_code=403,
        page_size=page_size,
        max_pages=max_pages,
        since_id=since_id,
        log_callback=log_callback,
    )
    accounts = {}
    latest_id = since_id
    for item in audits:
        audit_id = str(item.get("id") or "").strip()
        if audit_id:
            try:
                if latest_id is None or int(audit_id) > int(latest_id):
                    latest_id = audit_id
            except Exception:
                latest_id = audit_id or latest_id

        attempts = None
        # 列表项已能判定（responses/chat + 403）时跳过详情，加快扫描
        if not _response_looks_like_permission_403(item, attempts):
            if fetch_detail and audit_id:
                try:
                    detail = get_chenyme_request_audit_detail(
                        audit_id, access_token=access, root=root, log_callback=log_callback
                    )
                    if isinstance(detail, dict):
                        attempts = detail.get("attempts") or []
                        if isinstance(detail.get("audit"), dict):
                            merged = dict(detail["audit"])
                            merged.update(item)
                            for key, value in detail["audit"].items():
                                if merged.get(key) in (None, "") and value not in (None, ""):
                                    merged[key] = value
                            item = merged
                except Exception as exc:
                    if log_callback:
                        log_callback(f"[!] 读取审计详情失败 id={audit_id}: {exc}")
            if not _response_looks_like_permission_403(item, attempts):
                continue
        account_id = str(item.get("accountId") or "").strip()
        if not account_id:
            continue
        email = str(item.get("accountName") or item.get("email") or "").strip()
        provider = str(item.get("provider") or "grok_build").strip() or "grok_build"
        entry = accounts.setdefault(
            account_id,
            {
                "id": account_id,
                "email": email,
                "provider": provider,
                "audit_ids": [],
                "status_code": int(item.get("statusCode") or 403),
            },
        )
        if email and not entry.get("email"):
            entry["email"] = email
        if audit_id:
            entry["audit_ids"].append(audit_id)

    return {
        "accounts": accounts,
        "latest_audit_id": latest_id,
        "scanned": len(audits),
        "root": root,
        "access_token": access,
    }


def set_chenyme_accounts_enabled(account_ids, enabled, *, provider="grok_build",
                                 access_token=None, root=None, log_callback=None):
    """批量启用/禁用账号。优先 PATCH /accounts/batch，失败则逐个 PATCH。

    批量接口在号池混有已删除账号时会返回 accountPoolMismatch；此时回退逐个更新，
    并把 404 视为可跳过（审计里的旧 accountId 可能已被清理）。
    """
    ids = [str(item).strip() for item in (account_ids or []) if str(item).strip()]
    if not ids:
        return {"updated": 0, "ids": [], "skipped_ids": []}
    if not root or not access_token:
        root, access_token = _chenyme_admin_auth(log_callback=log_callback)
    provider = str(provider or "grok_build").strip() or "grok_build"
    endpoint = f"{root}/api/admin/v1/accounts/batch"
    try:
        payload = _chenyme_json(
            "PATCH",
            endpoint,
            access_token=access_token,
            json_body={"ids": ids, "enabled": bool(enabled), "provider": provider},
            timeout=60,
        )
        data = payload.get("data") if isinstance(payload, dict) else {}
        updated = int((data or {}).get("updated") or len(ids))
        if log_callback:
            action = "启用" if enabled else "禁用"
            log_callback(f"[+] 已批量{action} {updated} 个账号 (provider={provider})")
        return {"updated": updated, "ids": ids, "skipped_ids": [], "mode": "batch"}
    except Exception as batch_exc:
        if log_callback:
            log_callback(f"[*] 批量更新失败，回退逐个 PATCH: {batch_exc}")
        updated_ids = []
        skipped_ids = []
        for account_id in ids:
            try:
                _chenyme_json(
                    "PATCH",
                    f"{root}/api/admin/v1/accounts/{account_id}",
                    access_token=access_token,
                    json_body={"enabled": bool(enabled)},
                    timeout=30,
                )
                updated_ids.append(account_id)
            except Exception as exc:
                message = str(exc)
                if "HTTP 404" in message or "accountNotFound" in message:
                    skipped_ids.append(account_id)
                    if log_callback:
                        log_callback(f"[*] 账号 {account_id} 已不存在，跳过")
                    continue
                if log_callback:
                    log_callback(f"[!] 更新账号 {account_id} 失败: {exc}")
        if log_callback:
            action = "启用" if enabled else "禁用"
            log_callback(
                f"[+] 已逐个{action} {len(updated_ids)}/{len(ids)} 个账号"
                + (f"，跳过 {len(skipped_ids)} 个不存在" if skipped_ids else "")
            )
        return {
            "updated": len(updated_ids),
            "ids": updated_ids,
            "skipped_ids": skipped_ids,
            "mode": "single",
        }


def disable_chenyme_accounts_on_403(
    *,
    max_pages=10,
    page_size=50,
    since_id=None,
    dry_run=False,
    fetch_detail=False,
    log_callback=None,
):
    """扫描上游 403 审计，禁用对应账号，使后续请求自动换号。

    grok2api 调度只使用 enabled=true 的账号；禁用后下一请求会选其他号。
    注意：当前上游 403 在单次请求内通常不会自动重试（attemptCount=1），
    因此「同请求内换号重试」需依赖 grok2api 服务端 routing；本函数保证坏号不再被选中。
    """
    logger = log_callback or (lambda message: None)
    collected = collect_chenyme_403_accounts(
        max_pages=max_pages,
        page_size=page_size,
        since_id=since_id,
        fetch_detail=fetch_detail,
        log_callback=log_callback,
    )
    accounts = collected.get("accounts") or {}
    result = {
        "scanned": collected.get("scanned", 0),
        "matched": len(accounts),
        "disabled": 0,
        "disabled_ids": [],
        "accounts": list(accounts.values()),
        "latest_audit_id": collected.get("latest_audit_id"),
        "dry_run": bool(dry_run),
    }
    if not accounts:
        logger(
            f"[*] 403 扫描完成: scanned={result['scanned']} matched=0 "
            f"latest_id={result['latest_audit_id']}"
        )
        return result

    # 按 provider 分组批量禁用
    by_provider = {}
    for account in accounts.values():
        provider = str(account.get("provider") or "grok_build")
        by_provider.setdefault(provider, []).append(account)

    for provider, group in by_provider.items():
        ids = [item["id"] for item in group]
        labels = ", ".join(
            f"{item.get('email') or item['id']}" for item in group[:8]
        )
        if len(group) > 8:
            labels += f" ...(+{len(group) - 8})"
        if dry_run:
            logger(f"[dry-run] 将禁用 {len(ids)} 个 {provider} 账号: {labels}")
            result["disabled_ids"].extend(ids)
            continue
        logger(f"[*] 禁用 {len(ids)} 个上游 403 账号 ({provider}): {labels}")
        updated = set_chenyme_accounts_enabled(
            ids,
            False,
            provider=provider,
            access_token=collected.get("access_token"),
            root=collected.get("root"),
            log_callback=log_callback,
        )
        result["disabled"] += int(updated.get("updated") or 0)
        result["disabled_ids"].extend(updated.get("ids") or [])

    logger(
        f"[*] 403 处理完成: scanned={result['scanned']} matched={result['matched']} "
        f"disabled={result['disabled']} latest_id={result['latest_audit_id']}"
    )
    return result


def watch_chenyme_403_and_disable(
    *,
    interval_sec=15,
    max_pages=5,
    page_size=50,
    since_id=None,
    dry_run=False,
    fetch_detail=False,
    stop_callback=None,
    log_callback=None,
):
    """持续监控 request-audits：发现聊天 403 即禁用该号。

    stop_callback: 返回 True 时退出循环。
    """
    logger = log_callback or (lambda message: None)
    interval = max(3, int(interval_sec or 15))
    cursor = since_id
    # 首次运行：先定位当前最新 id，避免把历史 403 全部扫一遍（除非 since_id 显式为 0）
    if cursor is None:
        try:
            root, access = _chenyme_admin_auth(log_callback=log_callback)
            recent = list_chenyme_request_audits(
                access_token=access,
                root=root,
                status_code=403,
                page_size=1,
                max_pages=1,
                log_callback=log_callback,
            )
            if recent:
                cursor = str(recent[0].get("id") or "") or None
                logger(f"[*] 403 监控从最新审计之后开始: since_id={cursor}")
            else:
                logger("[*] 403 监控启动：暂无 403 审计")
        except Exception as exc:
            logger(f"[!] 403 监控初始化失败: {exc}")
            raise

    totals = {"cycles": 0, "disabled": 0, "matched": 0}
    logger(
        f"[*] 开始监控上游 403 并自动禁用账号: interval={interval}s dry_run={bool(dry_run)}"
    )
    while True:
        if callable(stop_callback) and stop_callback():
            logger("[*] 403 监控已停止")
            break
        totals["cycles"] += 1
        try:
            summary = disable_chenyme_accounts_on_403(
                max_pages=max_pages,
                page_size=page_size,
                since_id=cursor,
                dry_run=dry_run,
                fetch_detail=fetch_detail,
                log_callback=log_callback,
            )
            if summary.get("latest_audit_id"):
                cursor = summary["latest_audit_id"]
            totals["disabled"] += int(summary.get("disabled") or 0)
            totals["matched"] += int(summary.get("matched") or 0)
        except Exception as exc:
            logger(f"[!] 403 监控本轮失败: {exc}")
        # 可中断 sleep
        slept = 0
        while slept < interval:
            if callable(stop_callback) and stop_callback():
                logger("[*] 403 监控已停止")
                return {**totals, "since_id": cursor}
            time.sleep(min(1, interval - slept))
            slept += 1
    return {**totals, "since_id": cursor}

