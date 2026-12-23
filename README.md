# douyin-mcp

一个用 Rust 编写的最小化抖音搜索 / 评论 **MCP server**，通过 stdio 传输换行分隔的 JSON-RPC 2.0 消息，可挂载到任意支持 MCP 的客户端。

A minimal Rust **MCP server** exposing Douyin (Chinese TikTok) video search and comment retrieval over stdio JSON-RPC 2.0.

[![CI](https://github.com/lipeiying032/douyin-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/lipeiying032/douyin-mcp/actions/workflows/ci.yml)

## 功能

提供两个只读工具：

| 工具 | 用途 |
|---|---|
| `search_videos` | 按关键词搜索抖音公开视频，返回视频元数据 |
| `get_comments` | 读取指定抖音视频的公开评论（分页取到指定数量） |

不包含视频下载、用户主页批量抓取、登录态写入或任何修改类操作。

## 工具说明

### `search_videos`

按关键词搜索抖音公开视频。匿名模式使用公开视频索引发现真实抖音视频，分享页受限时改用抖音相关视频接口；配置 `DOUYIN_COOKIE` 后优先走抖音 Web 搜索接口。

输入参数：

| 参数 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `query` | string | 是 | — | 搜索关键词，1–100 个字符 |
| `limit` | integer | 否 | `10` | 返回数量，1–30 |
| `sort` | string | 否 | `relevance` | `relevance`（综合）、`most_like`（最多点赞）、`latest`（最新） |
| `publish_time` | string | 否 | `all` | `all`、`day`、`week`、`half_year` |

返回顶层字段：

- `query`：原始查询词
- `count`：本次返回的视频数
- `source`：数据来源，可能为
  - `douyin_web_api`（带 cookie 的直连搜索）
  - `bing_video_search_plus_douyin_share`（公开索引 + 抖音分享页）
  - `bing_video_search_plus_douyin_related`（公开索引 + 抖音相关视频接口）
- `note`（可选）：来源切换或降级说明
- `videos`：视频数组，每个视频包含

```json
{
  "aweme_id": "7717554273790107621",
  "title": "视频标题或描述",
  "desc": "视频描述",
  "author": "作者昵称",
  "digg_count": 802454,
  "comment_count": 10977,
  "share_url": "https://www.douyin.com/video/7717554273790107621",
  "create_time": 1796883129
}
```

### `get_comments`

读取指定抖音视频的公开评论（只读）。`video_id` 支持纯视频 ID、`douyin.com/video/...` 链接以及 `v.douyin.com` 短链。

输入参数：

| 参数 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `video_id` | string | 是 | — | 视频 ID 或抖音视频链接 |
| `limit` | integer | 否 | `20` | 返回评论数量，1–50 |

返回顶层字段：`video_id`、`count`、`total`、`has_more`、`next_cursor`、`source`、`comments`。每条评论包含：

```json
{
  "comment_id": "7095219358150296354",
  "text": "评论内容",
  "digg_count": 0,
  "user": "用户昵称",
  "user_id": "65493903201",
  "create_time": 1651984503,
  "ip_label": "广东",
  "reply_count": 0
}
```

图片评论的 `text` 可能为空字符串，该条评论仍会返回，并带有 `ip_label`、`digg_count` 等字段。

## 构建

需要 Rust stable 工具链。

```bash
cargo build --release
```

产物位于 `target/release/douyin-mcp`。可自行安装到 PATH：

```bash
install -m 755 target/release/douyin-mcp /usr/local/bin/douyin-mcp
```

## 测试

单元测试（不需要网络）：

```bash
cargo test
```

真实端到端 live 测试（**需要网络**，会实际访问抖音公开接口，输出会写到 `test-output/`，该目录已被 `.gitignore` 忽略）：

```bash
python3 tests/mcp_live.py target/release/douyin-mcp
```

脚本会启动 MCP server，依次发送 `initialize`、`tools/list`、`tools/call(search_videos)`、`tools/call(get_comments)`，校验返回字段并打印 `LIVE-TEST-PASS`。抖音接口或风控策略变化时结果可能波动，失败时请阅读工具返回的错误信息。

## MCP 客户端配置

stdio 传输，`args` 为空。将 `command` 指向已安装的二进制或本地构建产物：

```json
{
  "mcpServers": {
    "douyin": {
      "command": "/usr/local/bin/douyin-mcp",
      "args": [],
      "env": {
        "DOUYIN_COOKIE": "<可选：浏览器 Cookie 请求头，用于登录态直连搜索>"
      }
    }
  }
}
```

本地构建也可以写成：

```json
{
  "mcpServers": {
    "douyin": {
      "command": "/home/your-user/douyin-mcp/target/release/douyin-mcp",
      "args": []
    }
  }
}
```

匿名使用时不需要 `DOUYIN_COOKIE`，删除 `env` 或留空即可。若需要登录态直连搜索，由使用者通过运行环境注入：

```bash
export DOUYIN_COOKIE='<浏览器 Cookie 请求头>'
```

该值只从环境变量读取，仅发送到 `www.douyin.com`，不会写入日志、报告或仓库。

## 能力边界与限制

以下边界按当前实测如实说明：

- **匿名搜索**不走抖音 Web 搜索接口。该接口当前要求登录，直接请求会返回
  `{"status_code":2483,"status_msg":"请先登录，再继续搜索吧"}`。
  匿名搜索改为：公开视频索引（Bing Videos）发现真实抖音视频 URL → 优先读取抖音官方分享页的 `_ROUTER_DATA`；分享页被 WAF / 验证码拦截时，改用带 `a_bogus` 签名的抖音公开相关视频接口
  （`/aweme/v1/web/aweme/related/`）并按查询词筛选，结果仍为真实抖音视频。
- **`DOUYIN_COOKIE` 直连搜索**：代码已实现带登录 cookie 的抖音 Web 搜索路径，但本仓库作者没有可用登录 cookie，**未用有效 cookie 做过 live 验证**，不应视为已验证能力。请自行判断使用风险。
- **`get_comments` 匿名可用**：无需登录即可读取公开视频评论；一次最多 50 条。返回的 `has_more` / `next_cursor` 供参考，但当前入参没有 cursor 参数，重复调用会从第一页重新取。
- **验证码处理**：程序会识别并求解抖音 WAF 的 SHA-256 proof-of-work 挑战；遇到交互式滑块验证码时**不绕过**，而是熔断一段时间后重试，期间搜索走相关视频接口。分享页当前可能对部分出口 IP 触发验证码。
- **匿名 `sort` / `publish_time`**：在抓取后做本地过滤和排序；带有效 cookie 的直连路径才由抖音服务端筛选。
- **相关视频补齐**：优先返回标题/描述包含查询词的结果，不足时会用与 seed 相关的其他视频补齐，`note` 字段会说明来源切换。
- **接口稳定性**：抖音的 WAF、验证码、相关视频接口策略可能继续变化；程序会返回明确错误，不会伪造视频或评论。
- **只读**：仅提供搜索和评论两个工具，不实现视频下载、用户主页批量抓取或写入操作。

**仅供学习与个人使用。请遵守目标站点的服务条款与相关法律法规，控制请求频率，不要滥用。使用本工具产生的一切后果由使用者自行承担。**

## 架构简述

```text
src/main.rs   MCP stdio 协议 / 工具实现 / HTTP 会话 / 搜索回退 / 评论分页 / WAF 与验证码处理 / 单元测试
src/sign.rs   a_bogus 签名生成 / query 编码 / SM3 与 SHA-256 / 单元测试
tests/mcp_live.py   真实 MCP stdio 端到端客户端脚本
```

- 语言：Rust 2021，纯 HTTP，无浏览器 / Playwright / Selenium。
- HTTP：`ureq`（rustls TLS）。
- 签名：Rust 实现 `a_bogus`，SM3 / SHA-256 使用 RustCrypto 的 `sm3`、`sha2` crate。
- 响应解析：`serde_json`。
- MCP 传输：stdio，换行分隔 JSON-RPC 2.0；stdout 只输出协议消息。
- 请求策略：只读、顺序请求；随机间隔、指数退避重试、验证码识别与熔断、访客会话（ttwid / msToken / webid）轮换。

### 请求链路

1. `search_videos`
   - 设置了 `DOUYIN_COOKIE`：先调用抖音 Web 搜索接口 `/aweme/v1/web/general/search/single/`，携带 base 参数、`a_bogus`、`msToken`、`webid` 与用户 cookie。
   - 未设置 cookie，或 cookie 路径失败：使用公开视频索引（Bing Videos）发现真实抖音视频 URL。
   - 匿名元数据优先读取抖音官方分享页 `https://www.iesdouyin.com/share/video/{id}/` 的 `_ROUTER_DATA`。
   - 分享页出现验证码 / 限流时触发熔断，改用带 `a_bogus` 的抖音公开相关视频接口 `/aweme/v1/web/aweme/related/`，按查询词筛选并补齐真实视频元数据。
2. `get_comments`
   - 解析视频 ID / 完整链接 / 短链。
   - 调用 `/aweme/v1/web/comment/list/`，使用 Rust `a_bogus` 签名、`msToken`、`ttwid`；分页取到 `limit` 条（最大 50）。

## MCP 协议

- `initialize`：协商协议版本，返回 `protocolVersion`、`capabilities.tools.listChanged=false`、`serverInfo`。
- `notifications/initialized` 等通知：忽略，不返回响应。
- `tools/list`：返回 2 个工具及 JSON Schema。
- `tools/call`：成功返回 `content[].text`（JSON 字符串）+ `isError:false`；失败返回 `isError:true` + 可读原因。
- `ping`：返回空结果。未知方法返回 JSON-RPC `-32601`；非法 JSON 返回 `-32700`。

## 许可证

[MIT](LICENSE) © 2026 lipeiying032
