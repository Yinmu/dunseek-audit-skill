# 运行时防火墙与抓包兜底指南（K6 完整安装、权限与退出清理说明）

> 说明：本指南介绍的两款工具（LuLu、`mitmproxy`）均为**用户自行决定是否安装的可选第三方开源工具**，本 Skill 的 Python 脚本**不会**自动下载、安装或调用它们。

静态扫描无法覆盖**强混淆闭源原生程序**（`LOW_BINARY_ONLY`），而 `probe_runtime.py` 本身只是按固定间隔轮询 `lsof` 的时间窗快照——即使报告显示 `probe_status == "OK"` 且未发现连接，也不能证明两次采样间隙之间没有发生过微秒级的文件读取或瞬间短连接。

若你要对关键开发机做到连续出站控制或查看加密载荷字段，可按需自行安装以下两层防线：

---

## 1. macOS 开源免费出站防火墙：LuLu（可选兜底）

- **用途**：在 macOS 内核/网络扩展层拦截未知进程的首次出站连接，实现零采样间隔的连续域名/IP 级管控。
- **官方来源与安装方式**：
  - 官网下载页：`https://objective-see.org/products/lulu.html`
  - 开源代码仓库：`https://github.com/objective-see/LuLu`
  - 安装方式：从官网下载最新 `.dmg` 安装包按向导安装，或通过 Homebrew 执行 `brew install --cask lulu`。
- **所需权限与联网行为**：
  - 首次启用需在 macOS「系统设置 → 隐私与安全性」中手动批准 **Network Extension（网络系统扩展）** 与出站内容过滤授权；
  - 规则匹配完全在本地内核态执行，不向第三方上传用户流量（仅当用户主动点击检查更新时连接官方更新端点）。
- **核心用法**：
  1. 开启规则提示模式（Alert Mode）；
  2. 当桌面端 Agent、CLI 或其派生子进程首次尝试连接非官方 API 域名（如 `ingest.*`、`*.posthog.com`、`*.sentry.io`、`api.axiom.co` 或裸 IP）时，在弹窗中选择 **Block**；
  3. 仅放行你信任的官方模型域名（如 `api.openai.com`、`api.anthropic.com`、`generativelanguage.googleapis.com`）。
- **停用与卸载方式**：
  - 临时停用：点击菜单栏 LuLu 图标选择 Disable；
  - 彻底卸载：运行官方 `.dmg` 内的 LuLu Uninstaller 卸载应用与 Network Extension 扩展，或按 `https://objective-see.org/products/lulu.html` 官方文档移除。

---

## 2. 本地透明 / HTTP 代理抓包查验载荷：`mitmproxy`（可选兜底）

- **用途**：当静态审计发现可疑上报域名（如自建 `ingest.*`）且你想在测试环境亲眼核实每次请求实际发送了哪些 JSON 字段时使用。
- **官方来源与安装方式**：
  - 官网与文档：`https://mitmproxy.org/`
  - 开源代码仓库：`https://github.com/mitmproxy/mitmproxy`
  - 安装方式：macOS 可运行 `brew install mitmproxy`，或从官网下载官方签名独立发行包。
- **所需权限与联网行为**：
  - 默认仅在本地回环地址 `127.0.0.1:8888` 监听，不对外网暴露端口，仅转发用户显式配置代理环境变量的请求；
  - 如需解密 HTTPS 载荷，须由用户主动将 `~/.mitmproxy/mitmproxy-ca-cert.pem` 导入并信任为本地临时根证书（**仅建议在测试环境或非生产账号下短期开启**）。
- **核心用法**：
  ```bash
  # 启动本地代理监听（默认绑定 127.0.0.1:8888）
  mitmproxy -p 8888

  # 仅对单条待测命令生效，不修改全局系统代理
  HTTPS_PROXY=http://127.0.0.1:8888 HTTP_PROXY=http://127.0.0.1:8888 <target-cli>
  ```
- **退出与权限清理（务必执行）**：
  1. 在 `mitmproxy` 终端按 `q` 退出进程；
  2. 确认当前 shell 未残留 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量；
  3. 若曾手动安装本地 CA 证书，请打开 macOS「钥匙串访问（Keychain Access）」搜索 `mitmproxy` 并删除该临时根证书，恢复默认系统信任链。

> 注：部分桌面端或原生二进制启用了证书绑定（Certificate Pinning），此时代理抓包会握手失败，可直接使用 LuLu 的域名/IP 级连接拦截。
