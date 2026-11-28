# rDOS — 基于 TOS / S3 的极简文件暂存交换服务（Python + SQLite）

一个**面向 AI Agent 与跨网络文件交换的极简 MCP 服务**（附零依赖 Web 分享页 `/s/<token>` 与浏览器上传投放页 `/u/<token>`）。所有大文件直连火山引擎 TOS（或任意 S3 兼容对象存储），服务器只负责鉴权、元数据、配额与预签名。

```
                         ┌────────────────────────────┐
   MCP 客户端 ──POST /mcp──▶                          │──签名/元数据──▶ 火山 TOS / S3
   (API key / 上传key)     │     rdos (Python+SQLite) │                  ▲
                           │  · 三级授权 / 提取码 / 限流│                  │ 文件字节直连
   浏览器 ──/s/<token>────▶│  · 预签名直链 & 分片编排   │                  │ (预签名 URL)
   浏览器 ──/u/<token>────▶│  · 审计日志 & 自动清理     │                  │
                           └────────────────────────────┘         客户端/浏览器┘
```

## 权限模型

| 角色 | 凭据 | 能力 | 获取方式 |
|---|---|---|---|
| **PowerUser** | `RDOS_API_KEY` | 全部 24 个 MCP 工具（读写、整理、批量下载、授权、审计） | 服务配置 |
| **受限上传 Agent** | 上传 key (`ukey_...`) | 10 个受限工具：严格限定在授权目录内上传/续传/读写小文件，可限单文件/总容量/文件数 | `create_upload_key`（仅显示一次） |
| **Web 分享下载** | 分享链接 (`/s/share_...` 或单文件短链 `/d/share_...`) | 浏览器浏览/预览/下载，支持**单文件分享、提取码、最大下载次数、随时吊销** | `create_share_link`（仅显示一次） |
| **Web 拖拽投放** | 投放链接 (`/u/drop_...`) | 无需 MCP 客户端，人类直接浏览器拖拽上传，支持**盲投收件箱、提取码与配额限制** | `create_drop_link`（仅显示一次） |

> 安全基线：所有 token 仅在 SQLite WAL (`0600`) 存 SHA-256 哈希；提取码使用 PBKDF2-HMAC-SHA256 加盐存储；路径严格相对授权目录隔离，杜绝同名外部文件越权；活跃文档（`.html`/`.svg`/`.js`）禁止内联预览以防 Stored XSS。

## 一、准备火山引擎 TOS

1. **建桶**：创建私有标准存储桶（如 `rdos-exchange`），记录地域（`cn-beijing`、`cn-shanghai`、`ap-southeast-1` 等）。
   - 仅下载分享无需配置 CORS；
   - 若使用浏览器上传投放页 `/u/<token>`，需为桶配置允许 `RDOS_PUBLIC_URL` 来源的 `PUT` CORS 规则（暴露 `ETag` 头）。
2. **创建 IAM 子用户最小权限策略**：

```json
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "tos:GetObject", "tos:PutObject", "tos:DeleteObject",
        "tos:HeadBucket", "tos:ListBucket",
        "tos:AbortMultipartUpload", "tos:ListMultipartUploads", "tos:ListMultipartUploadParts"
      ],
      "Resource": ["trn:tos:::rdos-exchange", "trn:tos:::rdos-exchange/*"]
    }
  ]
}
```

## 二、单机极简部署（Python 3.11+）

### 方式 A：使用 `uv` 直接运行（推荐）

```bash
# 1. 安装依赖
uv sync

# 2. 生成配置与强随机 API Key
cp .env.example .env
uv run rdos init-key   # 填入 .env 的 RDOS_API_KEY，并补齐 TOS 五项配置

# 3. 启动服务
uv run rdos serve

# 4. 健康检查
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/readyz
```

### 方式 B：裸机 `systemd` 常驻服务

```bash
sudo useradd -r -s /usr/sbin/nologin rdos || true
sudo mkdir -p /opt/rdos /etc/rdos
sudo cp -r . /opt/rdos
cd /opt/rdos && sudo uv sync --no-dev
sudo cp .env.example /etc/rdos/rdos.env
# 编辑 /etc/rdos/rdos.env：填写 RDOS_API_KEY、TOS 参数，确保 RDOS_DB_PATH=/var/lib/rdos/rdos.db
sudo chmod 600 /etc/rdos/rdos.env && sudo chown rdos:rdos /etc/rdos/rdos.env
sudo cp systemd/rdos.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now rdos
```

**HTTPS**：建议前置 Caddy 或 Nginx 反代到 `127.0.0.1:8080`，并在 `.env` 设置 `RDOS_PUBLIC_URL=https://你的域名` 与 `RDOS_TRUST_PROXY=true`。

## 三、接入 MCP

### Claude Code / 通用 Streamable HTTP 客户端

```bash
claude mcp add --transport http rdos https://your-host/mcp \
  --header "Authorization: Bearer <RDOS_API_KEY>"
```

```json
{
  "mcpServers": {
    "rdos": {
      "type": "http",
      "url": "https://your-host/mcp",
      "headers": { "Authorization": "Bearer <RDOS_API_KEY>" }
    }
  }
}
```

## 四、配套 CLI 传输（免落盘并行分片 + SHA-256 核验）

同一套 Python 包自带轻量客户端命令，无需 `split` 占用双倍磁盘，跨 Linux/macOS 通用：

```bash
# 并发分片直传（自动计算并写入 SHA-256，大文件零额外占盘）
uv run rdos upload ./dataset.tar.gz dataset/dataset.tar.gz \
  --url https://your-host --key <API_KEY_OR_UKEY> --concurrency 4

# 流式下载并自动核验 SHA-256
uv run rdos download dataset/dataset.tar.gz ./dataset.tar.gz \
  --url https://your-host --key <API_KEY>
```

## 五、MCP 工具一览

- **上传与续传**（PowerUser + Uploader）：`request_upload`、`resume_upload`、`get_part_upload_urls`、`complete_upload`（支持省略 `etags` 自动拉取校验）、`abort_upload`、`list_parts`
- **浏览与内联小文件**（PowerUser + Uploader）：`list_files`（支持 `query` 搜索）、`stat_file`、`read_text_file`、`write_text_file`（≤512KiB 直接读写，免 `curl`）
- **文件管理**（PowerUser）：`get_download_url`、`batch_download_urls`、`copy_file`、`move_file`、`delete_file`、`delete_tree`（需 `confirm=true`）、`list_pending_uploads`、`storage_usage`
- **授权与审计**（PowerUser）：`create_upload_key`、`create_share_link`（目录/单文件 + 提取码 + 限次）、`create_drop_link`（Web 拖拽上传）、`list_grants`、`revoke_grant`、`query_audit_logs`

## 六、运行测试

```bash
uv sync --extra dev
uv run pytest -v
```
