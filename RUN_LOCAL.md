# 本地已接好的配置（MoeMail + CPA）

项目目录：

```bash
cd /Users/jun/Downloads/grok-register-main-extracted/grok-register-main
```

## 已写入 `config.json`

| 项 | 值 |
|----|-----|
| 邮箱 | `email_provider=moemail` |
| MoeMail | `https://mail.zhujump.com` + 你的 API Key |
| 域名 | `zhujump.com` |
| 代理 | `http://127.0.0.1:7897` |
| CPA 导出 | 开启 → `./cpa_auths` |
| CPA 上游 | `https://cli-chat-proxy.grok.com/v1` |
| `cpa_proxy` | `http://127.0.0.1:7897` |
| `cpa_headless` | `false`（有头，过 Turnstile 更稳） |

## 运行

```bash
source .venv/bin/activate   # 已用 uv 建好 .venv
python grok_register_ttk.py
# 或 CLI：
python grok_register_ttk.py --cli 1
```

若 CLI 参数不同，看 `python grok_register_ttk.py -h`。

成功后：

- 账本：`accounts_*.txt`
- CPA：`cpa_auths/xai-*.json`

## 说明

- 本仓库原版只有 duckmail/yyds/cloudflare/cloudmail；已新增 **moemail** 适配你的 `mail.zhujump.com`。
- 注册请用**有头**浏览器；无头容易 403 / 卡 Sign up。
- 代理请保持 Clash `7897` 开启。
