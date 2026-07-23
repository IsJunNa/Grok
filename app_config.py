"""负责应用配置的默认值、加载保存、规范化和运行前校验。"""
import json
import os
import tempfile
import urllib.parse

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

# chenyme 远端可上传的账号池类型（多选）
GROK2API_UPLOAD_PROVIDER_CHOICES = ("build", "web", "console")
# 默认只上传 Grok Build（CPA OAuth）
DEFAULT_GROK2API_UPLOAD_PROVIDERS = ["build"]

DEFAULT_CONFIG = {
    "duckmail_api_key": "",
    "cloudflare_api_base": "",
    "cloudflare_api_key": "",
    "cloudflare_auth_mode": "none",
    "cloudflare_path_domains": "/api/domains",
    "cloudflare_path_accounts": "/api/new_address",
    "cloudflare_path_token": "/api/token",
    "cloudflare_path_messages": "/api/mails",
    "cloudmail_api_base": "",
    "cloudmail_public_token": "",
    "cloudmail_domains": "",
    "cloudmail_path_messages": "/api/public/emailList",
    "moemail_url": "",
    "moemail_api_key": "",
    "moemail_domain": "",
    "proxy": "",
    "enable_nsfw": True,
    "register_count": 1,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36",
    "grok2api_auto_add_local": False,
    "grok2api_local_token_file": "",
    "grok2api_pool_name": "ssoBasic",
    # 远端上传类型多选：build / web / console；默认仅 build
    "grok2api_upload_providers": list(DEFAULT_GROK2API_UPLOAD_PROVIDERS),
    # 以下三项由 grok2api_upload_providers 同步，保留兼容旧逻辑/测试
    "grok2api_auto_add_remote": False,
    "grok2api_remote_base": "",
    "grok2api_remote_app_key": "",
    "grok2api_auto_add_console": False,
    "api_reverse_tools": "",
    "cpa_export_enabled": True,
    "cpa_auth_dir": "./cpa_auths",
    "cpa_copy_to_hotload": False,
    "cpa_hotload_dir": "",
    "cpa_base_url": "https://cli-chat-proxy.grok.com/v1",
    "cpa_proxy": "",
    "cpa_headless": False,
    "cpa_force_standalone": True,
    "cpa_mint_timeout_sec": 300,
    "cpa_mint_cookie_inject": True,
    "cpa_oidc_request_timeout_sec": 15,
    "cpa_oidc_poll_timeout_sec": 15,
    "grok2api_allow_legacy_full_save": False,
    "grok2api_auto_import_cpa": True,
    "grok2api_admin_username": "admin",
    "grok2api_admin_password": "",
    "email_provider": "duckmail",
    "yyds_api_key": "",
    "yyds_jwt": "",
    "defaultDomains": "",
}


config = DEFAULT_CONFIG.copy()

class ConfigError(RuntimeError):
    pass


def _require_bool(cfg, key):
    value = cfg.get(key)
    if type(value) is not bool:
        raise ConfigError(f"配置项 {key} 必须是布尔值 true/false")
    return value


def _require_int(cfg, key, minimum, maximum):
    value = cfg.get(key)
    if type(value) is not int:
        raise ConfigError(f"配置项 {key} 必须是整数")
    if not minimum <= value <= maximum:
        raise ConfigError(f"配置项 {key} 必须在 {minimum} 到 {maximum} 之间")
    return value


def _require_string(cfg, key, path=False):
    value = cfg.get(key)
    if not isinstance(value, str):
        raise ConfigError(f"配置项 {key} 必须是字符串")
    value = value.strip() if key not in ("user_agent",) else value
    if "\x00" in value:
        raise ConfigError(f"配置项 {key} 包含非法空字符")
    if path and value:
        os.path.expanduser(value)
    return value


def normalize_upload_providers(raw_providers=None, *, has_legacy_keys=False, legacy_cfg=None):
    """规范化远端上传类型列表。

    允许值：build / web / console。
    - 若显式提供列表（含空列表），以列表为准。
    - 若未提供列表但存在旧开关，则从旧开关迁移。
    - 否则默认仅 build。
    """
    allowed = set(GROK2API_UPLOAD_PROVIDER_CHOICES)
    if raw_providers is not None:
        if isinstance(raw_providers, str):
            parts = [p.strip().lower() for p in raw_providers.replace(";", ",").split(",")]
            items = [p for p in parts if p]
        elif isinstance(raw_providers, (list, tuple, set)):
            items = [str(p).strip().lower() for p in raw_providers if str(p).strip()]
        else:
            raise ConfigError(
                "配置项 grok2api_upload_providers 必须是数组，例如 [\"build\",\"web\"]"
            )
        unknown = [p for p in items if p not in allowed]
        if unknown:
            raise ConfigError(
                f"配置项 grok2api_upload_providers 含无效值: {unknown}; "
                f"允许值: {sorted(allowed)}"
            )
        # 保持固定顺序，去重
        return [p for p in GROK2API_UPLOAD_PROVIDER_CHOICES if p in set(items)]

    if has_legacy_keys and isinstance(legacy_cfg, dict):
        migrated = []
        if bool(legacy_cfg.get("grok2api_auto_import_cpa", False)):
            migrated.append("build")
        if bool(legacy_cfg.get("grok2api_auto_add_remote", False)):
            migrated.append("web")
        if bool(legacy_cfg.get("grok2api_auto_add_console", False)):
            migrated.append("console")
        return migrated

    return list(DEFAULT_GROK2API_UPLOAD_PROVIDERS)


def apply_upload_providers(cfg):
    """根据 grok2api_upload_providers 同步兼容布尔开关。"""
    providers = list(cfg.get("grok2api_upload_providers") or [])
    cfg["grok2api_upload_providers"] = providers
    cfg["grok2api_auto_import_cpa"] = "build" in providers
    cfg["grok2api_auto_add_remote"] = "web" in providers
    cfg["grok2api_auto_add_console"] = "console" in providers
    # Build 上传依赖 CPA mint；选中 Build 时自动打开本地 OIDC 导出
    if "build" in providers:
        cfg["cpa_export_enabled"] = True
    return cfg


def remote_sso_upload_enabled(cfg=None):
    """是否需要把 SSO 写入远端（Web 或 Console）。"""
    data = cfg if isinstance(cfg, dict) else config
    providers = data.get("grok2api_upload_providers")
    if isinstance(providers, (list, tuple, set)):
        return any(p in ("web", "console") for p in providers)
    return bool(data.get("grok2api_auto_add_remote") or data.get("grok2api_auto_add_console"))


def remote_upload_enabled(cfg=None):
    """是否启用任一远端 chenyme 池上传（Build / Web / Console）。"""
    data = cfg if isinstance(cfg, dict) else config
    providers = data.get("grok2api_upload_providers")
    if isinstance(providers, (list, tuple, set)):
        return any(p in GROK2API_UPLOAD_PROVIDER_CHOICES for p in providers)
    return bool(
        data.get("grok2api_auto_add_remote")
        or data.get("grok2api_auto_add_console")
        or data.get("grok2api_auto_import_cpa")
    )


def validate_config_structure(raw):
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a JSON object")
    # 列表默认值需要拷贝，避免共享可变对象
    base = {**DEFAULT_CONFIG, "grok2api_upload_providers": list(DEFAULT_GROK2API_UPLOAD_PROVIDERS)}
    cfg = {**base, **raw}
    bool_keys = (
        "enable_nsfw", "grok2api_auto_add_local", "grok2api_auto_add_remote",
        "grok2api_auto_add_console",
        "grok2api_allow_legacy_full_save", "cpa_export_enabled",
        "cpa_copy_to_hotload", "cpa_headless", "cpa_force_standalone",
        "cpa_mint_cookie_inject", "grok2api_auto_import_cpa",
    )
    for key in bool_keys:
        # 旧配置可能缺新 key；缺省时用 DEFAULT
        if key not in cfg:
            cfg[key] = DEFAULT_CONFIG[key]
        cfg[key] = _require_bool(cfg, key)
    cfg["register_count"] = _require_int(cfg, "register_count", 1, 2500)
    cfg["cpa_mint_timeout_sec"] = _require_int(cfg, "cpa_mint_timeout_sec", 30, 1800)
    cfg["cpa_oidc_request_timeout_sec"] = _require_int(cfg, "cpa_oidc_request_timeout_sec", 3, 120)
    cfg["cpa_oidc_poll_timeout_sec"] = _require_int(cfg, "cpa_oidc_poll_timeout_sec", 3, 120)
    string_keys = tuple(key for key, value in DEFAULT_CONFIG.items() if isinstance(value, str))
    path_keys = {"grok2api_local_token_file", "api_reverse_tools", "cpa_auth_dir", "cpa_hotload_dir"}
    for key in string_keys:
        cfg[key] = _require_string(cfg, key, path=key in path_keys)
    enums = {
        "email_provider": {"duckmail", "yyds", "cloudflare", "cloudmail", "moemail", "zhujump", "moe-mail"},
        "cloudflare_auth_mode": {"query-key", "bearer", "x-api-key", "x-admin-auth", "none"},
        "grok2api_pool_name": {"ssoBasic", "ssoSuper"},
    }
    for key, allowed in enums.items():
        value = cfg.get(key, DEFAULT_CONFIG.get(key, ""))
        if value not in allowed:
            raise ConfigError(f"配置项 {key} 的值无效: {value!r}; 允许值: {sorted(allowed)}")
        cfg[key] = value

    # 上传类型：显式列表优先；否则从旧布尔开关迁移
    has_providers_key = "grok2api_upload_providers" in raw
    has_legacy = any(
        key in raw
        for key in (
            "grok2api_auto_import_cpa",
            "grok2api_auto_add_remote",
            "grok2api_auto_add_console",
        )
    )
    cfg["grok2api_upload_providers"] = normalize_upload_providers(
        raw.get("grok2api_upload_providers") if has_providers_key else None,
        has_legacy_keys=has_legacy and not has_providers_key,
        legacy_cfg=raw,
    )
    apply_upload_providers(cfg)

    api_path_keys = {
        "cloudflare_path_domains", "cloudflare_path_accounts",
        "cloudflare_path_token", "cloudflare_path_messages",
        "cloudmail_path_messages",
    }
    for key in api_path_keys:
        value = cfg[key]
        if value and not value.startswith("/"):
            value = "/" + value
        cfg[key] = value

    url_keys = {
        "cloudflare_api_base", "cloudmail_api_base", "moemail_url",
        "grok2api_remote_base", "cpa_base_url",
    }
    for key in url_keys:
        value = cfg[key]
        if not value:
            continue
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ConfigError(f"配置项 {key} 必须是有效的 http/https URL")

    for key in path_keys:
        value = cfg[key]
        if value.startswith("~"):
            cfg[key] = os.path.expanduser(value)
    return cfg


def validate_run_requirements(cfg):
    cfg = validate_config_structure(cfg)
    provider = cfg["email_provider"]
    if provider == "cloudflare" and not cfg["cloudflare_api_base"]:
        raise ConfigError("Cloudflare 模式需要配置 cloudflare_api_base")
    if provider == "cloudmail":
        missing = [
            key for key in ("cloudmail_api_base", "cloudmail_public_token", "cloudmail_domains")
            if not cfg[key]
        ]
        if missing:
            raise ConfigError("Cloud Mail 模式缺少必需配置: " + ", ".join(missing))
    if provider in ("moemail", "zhujump", "moe-mail"):
        missing = [key for key in ("moemail_url", "moemail_api_key") if not cfg.get(key)]
        if missing:
            raise ConfigError("MoeMail 模式缺少必需配置: " + ", ".join(missing))
    if provider == "yyds" and not (cfg["yyds_api_key"] or cfg["yyds_jwt"]):
        raise ConfigError("YYDS 模式需要至少配置 yyds_api_key 或 yyds_jwt")
    needs_remote_auth = remote_upload_enabled(cfg)
    if needs_remote_auth:
        if not cfg.get("grok2api_remote_base"):
            raise ConfigError("远端上传缺少必需配置: grok2api_remote_base")
        # Build 与 chenyme Web/Console 需要 admin 密码；jiujiu532 仅 Web 回退可用 app_key
        providers = set(cfg.get("grok2api_upload_providers") or [])
        needs_admin = bool(providers & {"build", "web", "console"})
        if needs_admin and not (
            cfg.get("grok2api_admin_password") or cfg.get("grok2api_remote_app_key")
        ):
            # 仅选 web 时允许 app_key；含 build/console 时必须 admin 密码
            if providers & {"build", "console"}:
                if not cfg.get("grok2api_admin_password"):
                    raise ConfigError(
                        "上传 Grok Build / Console 需要配置 grok2api_admin_password"
                    )
            elif not (cfg.get("grok2api_admin_password") or cfg.get("grok2api_remote_app_key")):
                raise ConfigError(
                    "远端 token 入池缺少认证配置: 请填写 grok2api_admin_password"
                    "（chenyme/grok2api）或 grok2api_remote_app_key（jiujiu532）"
                )
    if cfg["cpa_export_enabled"] and cfg["cpa_copy_to_hotload"] and not cfg["cpa_hotload_dir"]:
        raise ConfigError("启用 CPA 热加载复制时必须配置 cpa_hotload_dir")
    return cfg


def validate_config(raw):
    """Backward-compatible full validation used before a run or save."""
    return validate_run_requirements(raw)



def _replace_config(value):
    config.clear()
    config.update(value)
    return config


def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            return _replace_config(validate_config_structure(loaded))
        except ConfigError:
            raise
        except Exception as exc:
            raise ConfigError(f"配置文件解析失败: {CONFIG_FILE}: {exc}") from exc
    return _replace_config(validate_config_structure(DEFAULT_CONFIG.copy()))


def save_config():
    normalized = validate_config_structure(config)
    _replace_config(normalized)
    config_dir = os.path.dirname(os.path.abspath(CONFIG_FILE))
    os.makedirs(config_dir, exist_ok=True)
    fd = None
    temp_path = None
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".config-", suffix=".json.tmp", dir=config_dir)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            json.dump(config, handle, indent=4, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except Exception:
            pass
        os.replace(temp_path, CONFIG_FILE)
        temp_path = None
        try:
            os.chmod(CONFIG_FILE, 0o600)
        except Exception:
            pass
    except Exception as exc:
        raise ConfigError(f"保存配置失败: {exc}") from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass
        if temp_path and os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except Exception:
                pass
    return config
