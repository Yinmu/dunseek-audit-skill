# 运行时防火墙与抓包兜底指南

静态扫描无法覆盖**强混淆闭源原生程序**（`LOW_BINARY_ONLY`），而 `probe_runtime.py` 本身只是按固定间隔轮询 `lsof` 的时间窗快照——即使报告显示 `probe_status == "OK"` 且未发现连接，也不能证明两次采样间隙之间没有发生过微秒级的文件读取或瞬间短连接。

若你要对关键开发机做到真正连续的出站控制，建议叠加以下两层运行时防线：

## 1. macOS 开源免费出站防火墙：LuLu（推荐首选）

- 官网：Objective-See LuLu（开源免费，无订阅费）
- 核心用法：
  1. 安装并开启规则提示模式（Alert mode）；
  2. 每当任何桌面端 Agent、CLI 或其派生子进程首次尝试连接**非官方 API 的域名**（例如 `ingest.*`、`*.posthog.com`、`*.sentry.io`、`api.axiom.co` 或裸 IP）时，LuLu 会直接拦截弹窗；
  3. 仅放行官方大模型域名（如 `api.openai.com`、`api.anthropic.com`、`generativelanguage.googleapis.com`），其余遥测域名直接选 **Block**（永久拉黑）。

## 2. 精确看清到底上传了什么载荷：`mitmproxy`

当静态审计发现可疑域名（如自建 `ingest.*`）但你想亲眼确认每次到底发了哪些字段时：

```bash
# 启动本地透明/HTTP 代理抓包（仅建议对测试环境或非关键项目使用）
mitmproxy -p 8888
```

配合代理环境变量运行目标 CLI：

```bash
HTTPS_PROXY=http://127.0.0.1:8888 HTTP_PROXY=http://127.0.0.1:8888 <target-cli>
```

> 注：很多桌面端或原生二进制默认自带证书绑定（Certificate Pinning），此时 LuLu 的**域名/IP 级内核拦截**依然有效，比抓包更稳妥。
