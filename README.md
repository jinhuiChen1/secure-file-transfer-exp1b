# 实验 1B 安全文件传输系统

本项目采用Web 开发路线。用户在浏览器登录后，可以查看自己的文件、分块上传和下载，并在连接中断后继续传输。系统支持多账号并发、密码或公钥登录，以及按账号分配传输带宽。

## 系统结构

| 模块 | 技术 | 职责 |
| --- | --- | --- |
| 浏览器 | Vue 3、TypeScript、Vite、Web Crypto | 登录界面、文件列表、传输进度、私钥签名和下载摘要校验 |
| 服务端 | Node.js、Express、ws、TypeScript | 提供 HTTPS 页面及接口、维护 WSS 长连接、认证会话、处理文件协议和限速 |
| 存储 | SQLite、专用文件目录 | 保存账号、文件元数据与上传断点，文件内容独立落盘 |
| 部署 | Docker、Docker Compose | 多阶段构建，运行时以非 root 用户启动，使用只读根文件系统和持久化数据卷 |

浏览器从 `https://localhost:8443` 加载页面，通过同源 HTTPS 接口登录，再使用 `wss://localhost:8443/transfer` 传输文件。Compose 将端口绑定到宿主机回环地址，适用于单机演示。

## 与讲义要求的对应关系

| 讲义页码 | 要求 | 项目实现 |
| --- | --- | --- |
| 33–35 | 安全传输、多用户并发、Web 架构 | 独立账号会话、HTTPS/WSS、浏览器界面、容器部署 |
| 36–37 | 长连接、应用层协议说明 | TCP keep-alive、每 20 秒发送 WebSocket Ping、连接复用和自定义二进制帧 |
| 40 | 断点续传、公钥认证、按身份限速 | 上传断点落盘、下载断点保留在页面内存、P-256 挑战签名、账号级带宽额度 |
| 44–48 | 显式传输完成条件、服务端访问控制、报头设计 | 文件大小和 SHA-256 校验、按所有者查询、受限数据目录、长度前缀与 JSON 报头 |

不同账号可同时传输。当前界面每个页面一次处理一个传输任务。

## 应用层协议

每条 WebSocket 二进制消息包含一个应用层帧。前后端共用 [协议编解码](backend/src/protocol.ts)。

```text
字节 0–3              后续 N 字节             剩余字节
┌───────────────────┬──────────────────────┬────────────────────┐
│ JSON 长度 N       │ UTF-8 JSON 报头       │ 二进制载荷          │
│ uint32，大端序    │ 最多 4 KiB            │ 最多 64 KiB         │
└───────────────────┴──────────────────────┴────────────────────┘
```

报头公共字段包括 `version`、`type`、`requestId` 和 `payloadLength`。当前协议版本为 1，响应回显请求编号。业务字段包括 `fileId`、`transferId`、`offset`、`size` 和 `sha256`，按消息类型出现。控制消息通常没有二进制载荷。

| 操作 | 请求和响应顺序 |
| --- | --- |
| 连接与保活 | HTTPS 登录 → 携带会话 Cookie 建立 WSS → 服务端周期性发送 Ping，浏览器协议栈回复 Pong → 同一连接继续处理业务 |
| 文件列表 | `LIST` 携带分页偏移 → 返回当前账号可见的记录和下一页偏移 |
| 上传 | `UPLOAD_INIT` 声明文件名、大小、摘要 → 返回任务 ID 和服务端偏移 → 循环发送 `UPLOAD_CHUNK` 并等待偏移确认 → `UPLOAD_FINISH` 校验后发布文件 |
| 下载 | `DOWNLOAD_INIT` 返回文件元数据 → 循环发送 `DOWNLOAD_CHUNK` 请求指定偏移 → 浏览器校验分块和全文件摘要后保存 |
| 限速 | 分块请求超出额度时返回 `THROTTLED` 和 `retryAfterMs` → 客户端等待后重试同一偏移 |

上传支持空文件，最大文件为 32 MiB。服务端按账号、文件名、大小和 SHA-256 匹配未完成任务，依据临时文件长度返回续传偏移。未完成文件使用 `.part`，达到声明长度并通过摘要校验后才进入文件列表。下载重连时，客户端从页面内存中已接收的位置继续，关闭或刷新页面后需重新下载。

## 认证与安全设计

- **传输保护**。HTTPS/WSS 使用 TLS，浏览器校验本地 CA 签发的 `localhost` 证书。登录与 WSS 握手检查请求来源。
- **身份认证**。密码用随机盐和 scrypt 派生后存入 SQLite。公钥登录通过 `/api/key-challenge` 获取 60 秒有效的一次性挑战，浏览器以 P-256 私钥签名，再向 `/api/key-login` 提交签名。服务端用预配置公钥验签，两种方式均签发带 `Secure`、`HttpOnly`、`SameSite=Strict` 的会话 Cookie。
- **文件隔离**。SQLite 查询使用预编译语句和参数绑定。列表、下载和续传按认证账号查询。服务端用 UUID 生成磁盘文件名，原文件名作为元数据保存。
- **资源保护**。服务端限制连接、请求频率、帧长度和存储配额，按账号用令牌桶控制文件载荷速率。Alice 为 1 MiB/s，Bob 为 256 KiB/s，同账号的连接、上传和下载共享额度。该实验验证应用层资源控制的效果，公网链路容量保护属于上游网络设施的范围。

## 快速启动

在 Windows 上启动 Docker Desktop 的 Linux 容器引擎。在项目根目录运行以下 PowerShell 命令。已有同一套开发证书且当前用户已信任其 CA 时，可跳过证书生成和导入。

```powershell
# 首次生成证书需要 openssl 在 PATH 中
powershell -NoProfile -ExecutionPolicy Bypass -File .\backend\New-LocalTls.ps1
Import-Certificate -FilePath '.\backend\certs\ca.cer' -CertStoreLocation 'Cert:\CurrentUser\Root'

# 仅新数据卷初始化账号时需要密码，长度为 12–128 个字符
$env:ALICE_PASSWORD = '替换为 Alice 的实验密码'
$env:BOB_PASSWORD = '替换为 Bob 的实验密码'

docker compose config --quiet
docker compose up --build -d
docker compose ps
```

打开 [应用首页](https://localhost:8443/) 或 [健康检查](https://localhost:8443/api/health)。已有 `app-data` 数据卷会沿用原账号密码和文件。日常启动用 `docker compose up -d`，停止用 `docker compose down`，普通停止会保留数据卷。

### 为 Alice 启用公钥登录

在同一个 PowerShell 会话执行下列命令。将私钥保存在用户目录，给容器传入 Base64 编码的 SPKI DER 公钥。

```powershell
$aliceKey = Join-Path $env:LOCALAPPDATA 'exp1b-alice-key.pem'
$alicePub = Join-Path $env:LOCALAPPDATA 'exp1b-alice-public.der'
if (-not (Test-Path $aliceKey)) {
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out $aliceKey
}
openssl pkey -in $aliceKey -pubout -outform DER -out $alicePub
$env:ALICE_PUBLIC_KEY = [Convert]::ToBase64String([IO.File]::ReadAllBytes($alicePub))
docker compose up -d
```

网页上输入 `alice`，选择 `$aliceKey` 对应的未加密 PKCS#8 PEM 私钥，再点击**公钥登录**。Bob 使用另一对密钥和 `BOB_PUBLIC_KEY`。源码归档时排除私钥、开发证书目录、账号数据和本地环境变量文件。

## 验收记录与复现

项目作者已按此前步骤完成容器和功能验收。以下步骤可用于复测和录屏。

| 验收项 | 操作与预期 |
| --- | --- |
| 双用户和完整性 | 用两个独立浏览器会话登录 Alice、Bob，同时上传文件。各自仅能浏览自己的文件。下载后用 `Get-FileHash -Algorithm SHA256` 对比原件和下载件。 |
| 长连接 | 登录后空闲 25 秒，再刷新列表和下载。用 `docker compose logs -f app` 观察同一个连接 ID 下的连续操作。 |
| 上传续传 | 用 Bob 上传约 8 MiB 文件，途中断开，再重连并选择原文件。确认显示非零续传偏移。可在中断后重启容器并重新登录，复测断点持久化。 |
| 下载续传 | 下载途中断开连接，保持页面打开。重连后点击同一文件，确认从非零偏移恢复，最终摘要一致。 |
| 公钥登录 | 使用绑定的 PEM 登录成功，使用其他有效但未绑定的私钥时认证失败。 |
| 账号限速 | 两个账号分别传相同大小的文件并计时。8 MiB 的理论传输时间约为 Alice 8 秒、Bob 32 秒，实际时间还包含请求和摘要校验。 |
| 容器隔离与持久化 | 用 `docker compose exec app id` 查看运行身份，检查根文件系统为只读。上传后重启容器，重新登录确认文件仍然存在。 |

## 源码入口

- [浏览器页面](frontend/src/App.vue)负责登录、请求重试及上传下载状态。
- [后端服务](backend/src/index.ts)负责认证、限速、文件持久化和 WSS 消息处理。
- [容器构建文件](Dockerfile)和 [Compose 配置](compose.yaml)定义构建步骤、端口映射、证书挂载与数据卷。
- [开发证书脚本](backend/New-LocalTls.ps1)生成本地 CA 和服务端证书。



