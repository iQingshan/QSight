# QSight OAST Gateway 部署（独立公网服务）

OAST Gateway 是 QSight 的**独立带外回连收集服务**：目标（SSRF/XXE/盲打等）把请求打到公网域名
`https://oast.example.com/oast/<token>`，Gateway 记录命中；主 QSight 只**主动出站**调用它的
管理 API 创建 token、拉取命中。**主 QSight 不需要暴露公网**，公网只需要暴露本目录的 Caddy（80/443）。

```text
目标 / 被利用方 ──(HTTP/HTTPS 回调)──▶ Caddy :80/:443 ──▶ gateway:8080（仅内部网络）──▶ SQLite 卷
主 QSight（内网/127.0.0.1）──(HTTPS 出站 + API Key)──▶ Caddy :443 /api/v1/* ──▶ gateway:8080
```

本目录包含：

| 文件 | 作用 |
| --- | --- |
| `compose.yml` | `gateway` + `caddy` 两个服务；只有 Caddy 发布 80/443；SQLite 落 `oast-data` 卷 |
| `Caddyfile` | TLS 自动签发；HTTP/HTTPS 都收回调（不强制跳转）；`/api/*` 仅 HTTPS；关闭访问日志；1 MiB body 上限 |
| `.env.example` | 域名、公网基地址、API Key 与调优参数模板 |
| `services/oast_gateway/Dockerfile` | 独立镜像，构建上下文只有 `services/oast_gateway/`，不含主 QSight 代码 |
| `services/oast_gateway/` | FastAPI + SQLite 实现（`python -m services.oast_gateway` 可本地运行） |
| `tests/test_oast_gateway.py` | 网关测试（鉴权、TTL、截断、上限、重启持久化、跨 token 隔离等） |

---

## 1. 前置条件

1. 一台有公网 IP 的服务器（VPS），已安装 Docker Engine 与 Compose v2（`docker compose version`）。
2. 一个专用域名，例如 `oast.example.com`，DNS `A`/`AAAA` 记录指向该服务器。
3. 防火墙/安全组放行入站 **TCP 80、TCP 443**（可选 UDP 443 给 HTTP/3）；**不要**放行 8080 或主 QSight 的 8787。
4. Caddy 会自动向 Let's Encrypt 申请证书，需要 80/443 能从公网访问；国内服务器若 80/443 受限，请换可用线路/机房，或自行在 Caddy 前置备案/CDN（此时回调路径与 `OPTIONS/PUT/PATCH/DELETE` 必须原样透传，且 `Host` 不变）。

> 主 QSight 与 Gateway 可以不在同一台机器。即使同机，也请走域名 HTTPS，不要用 `http://127.0.0.1` 作为主应用的 relay 地址（目标访问不到，且 Caddy 对明文 `/api/*` 返回 403）。

---

## 2. 部署步骤

```bash
cd deploy/oast-gateway

# 2.1 准备环境文件（含 API Key，绝不提交到版本库）
cp .env.example .env
# 生成一个强随机 API Key（只用 URL-safe 字符，避免 .env 转义问题）
python -c "import secrets; print(secrets.token_urlsafe(32))"

# 2.2 编辑 .env：至少改这三项
#   OAST_GATEWAY_DOMAIN=oast.example.com
#   OAST_GATEWAY_PUBLIC_BASE_URL=https://oast.example.com
#   OAST_GATEWAY_API_KEY=<上面生成的随机值>
# 注意：PUBLIC_BASE_URL 只写到 host（可带端口），不要带 /oast、/api、结尾斜杠；
#       必须与 DOMAIN 对应，生产必须用 https://。

# 2.3 构建并启动（首次会拉取 python/caddy 镜像并申请证书）
#     可选：启动前先做 Compose 插值校验（缺必填 env 会在这里报错）
docker compose config -q
docker compose up -d --build

# 2.4 查看状态与证书签发日志
docker compose ps
docker compose logs -f caddy      # 看到 certificate obtained / serving HTTPS 即可
docker compose logs gateway       # 只有 uvicorn 启动行；没有回调访问日志/API Key/回调路径/UA

# 2.5 可选：在运行中的 Caddy 容器内校验 Caddyfile 语法/配置（不改变服务）
docker compose exec caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
```

启动后：

- `caddy` 发布 `0.0.0.0:80`、`0.0.0.0:443`（含 UDP/443）。
- `gateway` **没有任何主机端口映射**，只通过内部网络 `oast-internal` 被 Caddy 以 `gateway:8080` 访问；且该网络是 `internal: true`，gateway 容器本身不能出公网。
- SQLite 在命名卷 `qsight-oast_oast-data` 的 `/data/oast_gateway.sqlite3`（WAL 模式，另有 `-wal`/`-shm` 文件）。
- Caddy 证书在 `qsight-oast_caddy-data` 卷，重建容器不会重复签发。

常用命令（都在 `deploy/oast-gateway/` 下执行）：

```bash
docker compose ps
docker compose logs --tail=100 gateway
docker compose restart caddy          # 改了 Caddyfile 后（admin API 已关闭，reload 用 restart）
docker compose up -d gateway          # 改了 .env 后重建 gateway 使新 env 生效
docker compose down                   # 停止（卷保留；不要加 -v，除非要清库）
```

---

## 3. 验证：公网域名与 `/oast/preflight`

按顺序执行，全部通过说明部署成功（示例域名 `oast.example.com`，替换成你的）：

```bash
BASE=https://oast.example.com

# 3.1 存活探针（无鉴权）
curl -fsS "$BASE/healthz"
# => {"ok":true}

# 3.2 关键：公网域名 /oast/preflight（无鉴权）
curl -fsS "$BASE/oast/preflight"
# => {"ok":true,"mark":"qsight-oast","base":"https://oast.example.com","configured":true}
#    mark 必须是 qsight-oast；configured 必须是 true（若为 false 说明 PUBLIC_BASE_URL 没配到位，
#    此时 base 来自请求 Host，生产禁止依赖该回退）。
#    base 应等于你配置的 OAST_GATEWAY_PUBLIC_BASE_URL。
#    /oast/preflight 在 Caddy 里必须由 gateway 处理，不能被当成 token 回调。

# 3.3 明文 HTTP 也支持回调与 preflight（不强制跳转 HTTPS）
curl -fsS "http://oast.example.com/oast/preflight"     # => 同上 JSON

# 3.4 管理 API 仅 HTTPS：明文 /api/* 被 Caddy 拒绝（应输出 403）
curl -sS -o /dev/null -w '%{http_code}\n' "http://oast.example.com/api/v1/me" \
  -H "Authorization: Bearer $OAST_GATEWAY_API_KEY"
# => 403

# 3.5 管理 API 鉴权 + 公网基地址（无 Key 或 Key 错 => 401；正确 => 200）
KEY='<你的 OAST_GATEWAY_API_KEY>'
curl -fsS "$BASE/api/v1/me" -H "Authorization: Bearer $KEY"
# => {"ok":true,"mark":"qsight-oast","public_base":"https://oast.example.com","time":"...Z","configured":true}
#    不回显 Key；也可以改用 -H "X-API-Key: $KEY"。

# 3.6 端到端：创建 token → 模拟目标回连（/oast/ 与 /o/）→ 拉取命中 → 删除
TOKEN_JSON=$(curl -fsS -X POST "$BASE/api/v1/tokens" \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"task_id":"deploy-check","intent_id":0,"label":"e2e","ttl_s":300}')
echo "$TOKEN_JSON"
# => {"ok":true,"token":"rl_...","url":"https://oast.example.com/oast/rl_...",
#     "expires_at":"...Z","created_at":"...Z","ttl_s":300,
#     "task_id":"deploy-check","intent_id":0,"label":"e2e"}
TOKEN=$(printf '%s' "$TOKEN_JSON" | python -c 'import json,sys; print(json.load(sys.stdin)["token"])')
URL=$(printf '%s' "$TOKEN_JSON" | python -c 'import json,sys; print(json.load(sys.stdin)["url"])')

# 模拟目标回连：两种路径、任意方法都返回 1x1 GIF（image/gif, 42 字节）
curl -fsS -o /dev/null -w 'GET  /oast/<token>            -> HTTP %{http_code} %{content_type}\n' -A 'deploy-check/1.0' "$URL?probe=1"
curl -fsS -o /dev/null -w 'POST /oast/<token>            -> HTTP %{http_code} %{content_type}\n' -X POST -d 'probe=2' "$URL"
curl -fsS -o /dev/null -w 'GET  /o/<token> (also works)  -> HTTP %{http_code} %{content_type}\n' "${URL/\/oast\//\/o\/}"
# 三种均应为 200 image/gif

# 拉取命中：hits 按 id 升序；next_after_id 可直接作为下一页 after_id
curl -fsS "$BASE/api/v1/tokens/$TOKEN/events?after_id=0&limit=200" -H "Authorization: Bearer $KEY" | python -m json.tool
# 可看到 hits[].ts(UTC ISO8601 ...Z)/method/path/ua/body/task_id/intent_id/label

# 清理（幂等；删除 token 及其全部事件）
curl -fsS -X DELETE "$BASE/api/v1/tokens/$TOKEN" -H "Authorization: Bearer $KEY"
# => {"ok":true,"token":"rl_...","deleted_events":3}
```

> 说明：`OAST_GATEWAY_API_KEY` 建议只放进 `.env`，在 shell 里用 `set -a; . ./.env; set +a` 或手动 `export KEY=...`，避免进入 shell history / CI 日志。上面 `$OAST_GATEWAY_API_KEY` 若未导出可手动替换为 `$KEY`。

---

## 4. 在主 QSight 里配置（设置页 / `.env`）

主 QSight 只保存 **Gateway 的基地址 + API Key**，通过出站 HTTPS 调管理 API。打开 QSight 的
**设置 → OAST 带外回连**（group `oast`，字段标签以设置页显示为准），按下面填写并保存：

| 设置页字段（配置键） | 填写值 | 说明 |
| --- | --- | --- |
| 启用带外回连 `oast_enabled` | 开 | 关闭后不再注册 token / 提示带外可用 |
| OAST Provider `oast_provider` | `relay` | 使用独立公网 Gateway（`local` 是主服务内存接收；`interactsh` 是可选外部服务） |
| 回调基地址 `oast_base_url` | `https://oast.example.com` | 目标能访问到的公网回连基址；relay 模式下也用于 preflight 与 API 基址回退。**不要填主 QSight 地址** |
| Relay API 基地址 `oast_relay_api_base` | `https://oast.example.com` | Gateway 根地址（不带 `/api/v1`；带上也能识别，留空会回退 `oast_base_url`） |
| Relay API Key `oast_relay_api_key` | 与 `.env` 中 `OAST_GATEWAY_API_KEY` 完全相同 | 密钥字段，只写不读，API/审计不回显；留空保存 = 不修改 |
| OAST Token TTL `oast_token_ttl_s` | `86400`（或更短） | 注册 token 的生命周期（秒）；Gateway 侧 `OAST_GATEWAY_TOKEN_TTL_S` 是默认值，`OAST_GATEWAY_MAX_TTL_S` 是上限（默认 30 天） |
| Relay 请求超时 `oast_relay_timeout_s` | `5` | 访问 Gateway 管理 API 的超时（秒） |
| 回调主机地址 `agent_callback_host` | 留空 | 仅 local/interactsh 的 `advertise_url` 用；relay 的 URL 由 Gateway 返回，不自行拼接 |
| Interactsh 服务地址/Token | 留空 | 本方案不用 |

保存后点该页的**测试连接**（主应用 `POST /api/oast/test`）：relay provider 会做两项检查——
1. `GET {oast_base_url}/oast/preflight`，要求 HTTP 200 且响应包含 `qsight-oast`；
2. `GET {relay_api_base}/api/v1/me` 带 `Authorization: Bearer <key>`，要求 200。
两项都 `ok` 才算连通；失败时检查下方“排障”。

等价的 `.env`（主 QSight 根目录的 `.env`，改完需重启主应用或按设置页热更新）：

```dotenv
QS_OAST_ENABLED=true
QS_OAST_PROVIDER=relay
QS_OAST_BASE_URL=https://oast.example.com
QS_OAST_RELAY_API_BASE=https://oast.example.com
QS_OAST_RELAY_API_KEY=<与 deploy/oast-gateway/.env 中 OAST_GATEWAY_API_KEY 相同>
QS_OAST_TOKEN_TTL_S=86400
QS_OAST_RELAY_TIMEOUT_S=5
# QS_AGENT_CALLBACK_HOST=        # relay 模式留空
```

生效后，`oast_new` 等工具会向 Gateway 注册 `rl_` 前缀 token，返回 `https://oast.example.com/oast/rl_...`；
`oast_check` / `verify_ssrf` 等通过 `GET /api/v1/tokens/rl_.../events?after_id=N` 增量拉取命中。

### 不要暴露主应用

- 本 compose **只**运行 Gateway 与 Caddy，没有 QSight 主应用；不要把主应用加进来，也不要把主应用的 8787 端口映射到公网。
- 主 QSight 保持默认的 `QS_HOST=127.0.0.1`（或只监听内网/VPN）；它访问 Gateway 是**出站** HTTPS，不需要任何入站端口。
- 目标只需能访问 Gateway 域名；主应用所在内网、控制台、数据库、`/api/*` 管理接口都不应出现在公网。
- 如果主应用与 Gateway 同机：仍建议主应用绑定 127.0.0.1，由本机反向代理或 VPN 访问；不要为了 relay 把主应用 `QS_HOST` 改成 `0.0.0.0`。
- 不要在 Gateway 域名上反代/挂载主应用路径；Gateway 只应暴露 `/healthz`、`/oast/*`、`/o/*`、`/api/v1/*`（其他路径 Caddy 直接 404）。

---

## 5. 安全模型与行为边界

| 项目 | 行为 |
| --- | --- |
| 管理 API 鉴权 | 单一 API Key：`Authorization: Bearer <key>` 或 `X-API-Key: <key>`；常数时间比较（`hmac.compare_digest`）；所有鉴权失败 **401**。鉴权在纯 ASGI 网关层先于路由与 body 解析执行：`/api/*`（含未知路径、非法 JSON body、OPTIONS）未通过鉴权一律 401，不泄露端点/校验细节 |
| 未配置 Key | fail-closed：`python -m services.oast_gateway` 启动直接报错退出（exit 2）；ASGI 启动时 lifespan 抛错拒绝服务；即使构造了 app，所有 `/api/*` 也返回 **503**，不会默认空 Key 放行；compose 用 `${OAST_GATEWAY_API_KEY:?...}` 在部署层强制要求 |
| 回调鉴权 | 无；URL 中的 token 就是能力凭证（可产生命中，不能读取事件）。token 固定 `rl_` 前缀 + 至少 16 位随机串（实际 `rl_` + 32 位 URL-safe 随机） |
| 非法 token | 格式不匹配（`^rl_[A-Za-z0-9_-]{16,64}$`）或库中不存在：回调 **404**，不记录；SQL 全部参数化，不拼接 token |
| 过期 token | 回调 **410**，不记录；过期后 `GET .../events` 仍可在宽限期内返回已有 hits（`expired:true`）；过期超过 `OAST_GATEWAY_EXPIRED_GRACE_S`（默认 1h）在启动/创建 token 时清理 token 与事件；容量不足时已过期 token 可提前清理 |
| 事件字段 | `id, ts(UTC ISO8601 毫秒 ...Z), method, path(相对路径+query), ua, body` + 所属 token 的 `task_id/intent_id/label`；`/api/v1/events` 额外带 `token` |
| 输入截断 | body 流式只读前 **64 KiB**，UTF-8 解码后存前 **2000 字符**；UA 200 字符；path 400 字符；method 10 字符；Caddy 边缘再限 **1 MiB**（超出 413） |
| 命中上限 | 单 token 最多保留最新 **200** 条（最旧的被丢弃）；全库 `OAST_GATEWAY_MAX_EVENTS`（默认 500000）超限丢弃最旧事件；`OAST_GATEWAY_MAX_TOKENS`（默认 10000）满时返回 **429**（先清理已过期 token，绝不驱逐存活 token；调大上限需重建容器） |
| 持久化 | SQLite WAL + `busy_timeout=5000ms` + `synchronous=NORMAL`；每次操作独立连接、写操作串行化；重启后 token 与事件保留；启动时仅清理“过期超过宽限期”的 token |
| 请求头 | 不保存 `Authorization`/`X-API-Key`/Cookie 等任何请求头，只存 `User-Agent`（截断后）；不记录访问日志（uvicorn `access_log=False` + Caddy 无 `log` 指令） |
| CORS | 不启用：无 `Access-Control-Allow-Origin`；OPTIONS 回调按普通命中记录并返回 GIF |
| Host 注入 | 生产必须设置 `OAST_GATEWAY_PUBLIC_BASE_URL`：token 的 `url`、`/oast/preflight` 的 `base`、`/api/v1/me` 的 `public_base` 都只用该配置值。未配置时才回退请求 `Host`（仅本地开发），此时 `configured:false`；Caddy 不改变 Host，配置后不再受 Host 影响 |
| 明文 API | Caddy 的 HTTP vhost 对 `/api/*` 直接 403（不跳转、不转发），API Key 不会走明文；回调/preflight 仍可走 HTTP |
| 文档暴露 | `/docs`、`/redoc`、`/openapi.json` 全部关闭（404） |
| 进程 | 容器内 gateway 以 UID 10001 非 root 运行，`read_only` 根文件系统、`cap_drop: ALL`、仅 `/data` 卷与 `/tmp` 可写；Caddy 只保留 `NET_BIND_SERVICE` |

已知边界（不是漏洞，但请知晓）：

- **单 Key**：所有 QSight 实例/任务共用一个 Key；轮换是“全量替换”。Key 只保护管理 API，不保护回调（回调靠不可猜测 token）。
- **无内置限流**：管理 API 与回调没有速率限制；需要时请在前面加 WAF/网关限流，或调低 `OAST_GATEWAY_MAX_TOKENS` / `OAST_GATEWAY_MAX_EVENTS`。回调洪泛只会影响对应 token（最多 200 条）并可能挤掉全库最旧事件。
- **回调 token 泄露**：拿到 URL 的人可以伪造命中（只有该 token 的）；对结论有影响的场景请结合来源 IP/多信号判断。事件不记录来源 IP（按需求仅 ts/method/path/ua/body）。
- **SQLite 单写者**：适合中小规模（默认上限内）；高并发写入下写事务串行，属预期。需要多实例/高可用请改用外部数据库（当前版本未提供）。
- Gateway 不解析/不执行回调内容，只按字节截断保存；`path` 为相对路径（含 query），不含 Host。

---

## 6. 备份、恢复与密钥轮换

### 6.1 备份（在线，WAL 安全）

不要直接 `cp` 正在写入的 `.sqlite3`（WAL 中可能有未合并数据）。用 SQLite 在线备份 API 在容器内生成一致性副本：

```bash
cd deploy/oast-gateway
mkdir -p backups

docker compose exec -T gateway python - <<'PY'
import sqlite3
src = sqlite3.connect('/data/oast_gateway.sqlite3')
dst = sqlite3.connect('/data/oast_backup.sqlite3')
with dst:
    src.backup(dst)
dst.close(); src.close()
PY

docker compose cp gateway:/data/oast_backup.sqlite3 "./backups/oast-$(date +%Y%m%d-%H%M%S).sqlite3"
docker compose exec -T gateway rm -f /data/oast_backup.sqlite3
ls -lh backups/
```

- 备份文件含 token 与命中内容（可能含敏感数据），请加密存放、限制访问。
- 建议对 `backups/` 做定期轮转；数据量很小，可每日备份。
- 也可用 `docker compose stop gateway` 后拷贝 `qsight-oast_oast-data` 卷，但会短暂中断回调。

### 6.2 恢复

```bash
cd deploy/oast-gateway
BACKUP="$PWD/backups/oast-20250101-000000.sqlite3"   # 换成实际文件

# 1) 停止写入（Caddy 可一起停，避免恢复期间请求打到空库）
docker compose stop caddy gateway

# 2) 清掉旧库的 WAL/SHM，避免把旧 WAL 应用到新库
docker compose run --rm --no-deps --entrypoint sh gateway \
  -c 'rm -f /data/oast_gateway.sqlite3 /data/oast_gateway.sqlite3-wal /data/oast_gateway.sqlite3-shm'

# 3) 把备份复制进卷
docker compose run --rm --no-deps -v "$BACKUP:/restore.sqlite3:ro" --entrypoint sh gateway \
  -c 'cp /restore.sqlite3 /data/oast_gateway.sqlite3'

# 4) 启动并验证
docker compose up -d
curl -fsS "https://oast.example.com/api/v1/me" -H "Authorization: Bearer $OAST_GATEWAY_API_KEY"
```

### 6.3 轮换 API Key

1. 生成新 Key：`python -c "import secrets; print(secrets.token_urlsafe(32))"`。
2. 改 `deploy/oast-gateway/.env` 的 `OAST_GATEWAY_API_KEY=<new>`，执行 `docker compose up -d gateway`（会重建 gateway 容器；Caddy/数据卷不受影响）。
3. 立刻在 QSight **设置 → OAST → Relay API Key** 填新 Key 保存（或改主应用 `.env` 后重启），点“测试连接”。
4. 旧 Key 立即 401。**已签发的回调 token 不受影响**（回调不需要 Key），未过期的 token 可继续收命中；如需让旧 token 立刻失效，用 `DELETE /api/v1/tokens/<token>` 逐个删除，或清空数据卷（会丢全部事件）。
5. 若怀疑 Key 泄露：轮换后检查 Gateway 所在主机与 Caddy 访问日志（本部署默认没有访问日志，无需清理）；确认 `.env` 权限（`chmod 600 .env`）。

> 修改 `OAST_GATEWAY_PUBLIC_BASE_URL` 或域名同理：重建 gateway（以及更新主应用 `oast_base_url`/`oast_relay_api_base`）。**已签发 token 的 URL 不会追溯改写**，旧域名失效后请重新注册 token。

---

## 7. API 速查（管理 API 需鉴权；失败 401）

时间均为 UTC ISO 8601 毫秒（`...Z`）。所有管理 API 响应 `Cache-Control: no-store`。

### `POST /api/v1/tokens`

请求体（全部可选）：

```json
{"task_id": "task-123", "intent_id": 7, "label": "ssrf", "ttl_s": 300}
```

- `task_id` / `intent_id`：字符串或整数（按原类型回显；空串归一为 `null`；字符串最长 128）；`label` 最长 200；`ttl_s` 范围 `1..OAST_GATEWAY_MAX_TTL_S`（默认上限 2592000 = 30 天），缺省用 `OAST_GATEWAY_TOKEN_TTL_S`（默认 86400）；越界/类型错返回 422。未知字段忽略。
- 响应 **200**：

```json
{"ok": true, "token": "rl_...", "url": "https://oast.example.com/oast/rl_...",
 "expires_at": "2027-01-15T08:00:00.000Z", "created_at": "2027-01-15T07:55:00.000Z",
 "ttl_s": 300, "task_id": "task-123", "intent_id": 7, "label": "ssrf"}
```

- 达到 token 上限：**429** `{"detail":"token limit reached"}`。

### `GET /api/v1/tokens/{token}/events?after_id=0&limit=200`

```json
{"ok": true, "token": "rl_...", "hits": [
  {"id": 1, "ts": "2027-01-15T07:56:01.123Z", "method": "GET", "path": "/oast/rl_...?x=1",
   "ua": "curl/8", "body": "", "task_id": "task-123", "intent_id": 7, "label": "ssrf"}
 ], "next_after_id": 1, "has_more": false, "expired": false}
```

- `after_id`（>=0，默认 0）只返回 `id > after_id` 的命中，按 `id` 升序；`limit` 1..500（默认 200）；单 token 最多存 200 条。
- `next_after_id` = 本页最后一条命中 id（空页时等于传入的 `after_id`）；`has_more` 表示还有下一页。
- 不存在/已删除/格式非法 token：**404**；已过期 token（在宽限期内）仍 **200**，返回剩余 hits 且 `expired:true`，不会再有新命中。

### `GET /api/v1/events?after_id=0&limit=200`

返回所有 token 的命中（每条额外带 `token`），结构 `{ok, hits, next_after_id, has_more}`，常用于调试或未来聚合；游标是全局自增 `id`。

### `DELETE /api/v1/tokens/{token}`

幂等：返回 **200** `{"ok":true,"token":"rl_...","deleted_events":N}`（不存在/非法格式时 `deleted_events:0`）。删除后该 token 回调 404、事件接口 404。

### `GET /api/v1/me`（连接测试）

```json
{"ok": true, "mark": "qsight-oast", "public_base": "https://oast.example.com",
 "time": "2027-01-15T08:00:00.000Z", "configured": true}
```

不回显 Key、不含 Header。`configured` 表示 `OAST_GATEWAY_PUBLIC_BASE_URL` 是否已配置（false 仅限本地开发回退）。

### 无鉴权端点

- `GET /healthz` → `{"ok":true}`。
- `GET /oast/preflight` → `{"ok":true,"mark":"qsight-oast","base":"<public_base>","configured":true}`；注册在 `/oast/{token}` 之前，绝不会被当作 token 捕获。
- `GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS /o/{token}` 与 `/oast/{token}`：记录命中并返回 1x1 GIF（`image/gif`，42 字节；HEAD 仅响应头、body 为空）；未知 token 404、过期 410、均不记录；不要求也不校验鉴权头。`OPTIONS` 不带任何 CORS 响应头。

其他：`/docs`、`/openapi.json`、未知路径一律 404；非法 token 或 SQL 注入样式输入不会进入 SQL（格式不匹配直接 404）。`/api/*` 明文 HTTP 由 Caddy 返回 403（应用本身若被直接访问则无此限制——所以 gateway 不发布主机端口、只允许 Caddy 访问）。

---

## 8. 排障

| 现象 | 排查 |
| --- | --- |
| `docker compose up` 报 `set OAST_GATEWAY_API_KEY ...` / `set OAST_GATEWAY_DOMAIN ...` | `.env` 缺失或必填项为空；确认在 `deploy/oast-gateway/` 下执行，`docker compose config` 可检查插值结果 |
| Caddy 日志证书申请失败 | DNS 未指向本机 / 80、443 未放行 / 80 被占用 / Let's Encrypt 频率限制（可临时设 `OAST_GATEWAY_ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory` 测试，证书浏览器不信任但可验证链路；测完移除并重启） |
| `preflight` 返回 `mark` 不是 `qsight-oast` | 域名解析到了别的服务/旧反代；检查 DNS、Caddy 是否为本 compose 实例 |
| `preflight` 返回 `"configured": false` 或 `base` 是奇怪的主机名 | `.env` 的 `OAST_GATEWAY_PUBLIC_BASE_URL` 未设置/为空或未重建 gateway；执行 `docker compose up -d gateway`。生产必须配置，避免 Host 注入 |
| 主应用测试连接：`GET .../api/v1/me` 403 | 主应用 `oast_relay_api_base` 用了 `http://` → Caddy 拒绝明文 `/api/*`；改成 `https://` |
| 测试连接 401 | 主应用 `oast_relay_api_key` 与 gateway `.env` 的 `OAST_GATEWAY_API_KEY` 不一致（注意首尾空格、引号）；`docker compose up -d gateway` 让新 env 生效后再测 |
| 管理 API 502 | `docker compose ps` 看 gateway 是否 healthy；`docker compose logs gateway`；常见为数据卷权限/启动失败（如 DB 路径不可写、API Key 未配置）。gateway 必须 healthy 后 Caddy 才会启动 |
| 回调 404 | token 格式必须是本 gateway 签发的 `rl_...`；本地 12-hex token 不适用于 relay；token 可能已删除/被清理，重新 `oast_new` 注册 |
| 回调 410 | token TTL 到期；事件不再记录（宽限期内仍能读到最后命中）。重新注册，或调大主应用 `oast_token_ttl_s`（≤ gateway `OAST_GATEWAY_MAX_TTL_S`） |
| 回调 413 | 请求体超过 Caddy 的 1 MiB 上限；gateway 本身只读前 64 KiB、存前 2000 字符 |
| 回调 405 | 只允许 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS；`TRACE` 等被拒 |
| 拉取命中为空 | 看 `expired`、`has_more`、`after_id` 是否过大；调 `GET /api/v1/events` 确认全库；目标是否真的访问到了域名（DNS/出网/HTTP 方法） |
| 创建 token 429 | 存活 token 达到 `OAST_GATEWAY_MAX_TOKENS`；等待过期或调大上限后重建 gateway；也可用主应用清理旧 token（DELETE） |
| 事件被提前挤掉 | 单 token 仅保留最新 200 条；全库超过 `OAST_GATEWAY_MAX_EVENTS` 会丢最旧事件；及时 `oast_check` 拉取，或调大上限 |
| 容器重启后数据没了 | 确认使用的是命名卷 `qsight-oast_oast-data`，没有 `docker compose down -v`；`docker compose run` 不要覆盖 `/data` 挂载之外的路径 |
| gateway 起不来：`OAST_GATEWAY_API_KEY is not configured` | 未传 Key 或为空；本服务 fail-closed 设计，不会用空 Key 放行 |

查看容器内数据库（只读排查）：

```bash
docker compose exec gateway python -c "import sqlite3; c=sqlite3.connect('/data/oast_gateway.sqlite3'); print('tokens', c.execute('select count(*) from tokens').fetchone()[0], 'events', c.execute('select count(*) from events').fetchone()[0]); print(c.execute('pragma journal_mode').fetchone()[0])"
# 预期: tokens N events M\nwal
```

---

## 9. 本地开发与测试（不用 Docker）

需要 Python 3.11+，依赖 `fastapi`、`uvicorn`、`pydantic`（见 `services/oast_gateway/requirements.txt`；主仓库 dev 依赖已包含）。

```bash
# 在仓库根目录（QSight/qsight）执行
python -m pip install -r services/oast_gateway/requirements.txt   # 如尚未安装

# 方式 A：模块启动（默认 127.0.0.1:8080，关闭 access log）
export OAST_GATEWAY_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export OAST_GATEWAY_PUBLIC_BASE_URL="http://127.0.0.1:8080"   # 本地显式配置；不配则回退请求 Host（configured:false）
export OAST_GATEWAY_DB_PATH="./data/oast_gateway.sqlite3"
python -m services.oast_gateway
# PowerShell: $env:OAST_GATEWAY_API_KEY="..."; $env:OAST_GATEWAY_PUBLIC_BASE_URL="http://127.0.0.1:8080"; python -m services.oast_gateway

# 方式 B：uvicorn
uvicorn services.oast_gateway.asgi:app --host 127.0.0.1 --port 8080 --no-access-log
# 或工厂函数：uvicorn services.oast_gateway:create_app --factory --host 127.0.0.1 --port 8080 --no-access-log
```

- 本地默认绑定 `127.0.0.1:8080`（`OAST_GATEWAY_HOST`/`OAST_GATEWAY_PORT` 可改）；容器内由 compose/Dockerfile 设为 `0.0.0.0:8080` 且不发布主机端口。
- 不配置 Key：`python -m services.oast_gateway` 立即以 exit 2 退出并提示；`uvicorn ... asgi:app` 在启动阶段抛 `RuntimeError`；即使绕过启动，`/api/v1/*` 也返回 503。
- 本地未配置 `OAST_GATEWAY_PUBLIC_BASE_URL` 时，token 的 `url`/preflight 的 `base` 会用请求 `Host` 拼装——**仅供本地开发**，生产必须在 `.env` 配置并由 Caddy 暴露。
- 不想污染仓库 `data/` 时可设 `OAST_GATEWAY_DB_PATH` 到临时文件。

运行测试（使用临时 SQLite，不碰仓库数据）：

```bash
python -m pytest tests/test_oast_gateway.py -q
```

覆盖：鉴权失败 401 / 未配置 Key fail-closed（503 + 启动拒绝）/ 注册 → `/o/` 与 `/oast/` 七种方法回调 → 事件字段/游标/increment / 未知与非法 token 404 且不记录（含 SQL 注入样式）/ TTL 过期 410 停止记录与清理 / body 64KiB 读上限与 2000 字符存储上限、UA/path/method 截断 / 单 token 200 条与全库事件上限 / 重启持久化 / preflight 不被 token 捕获 / 跨 token 隔离与 DELETE / 输入校验 / 无 CORS / API key 不落库 / 并发写入。

> 部署验证环境提示：本仓库开发机若无 Docker/Caddy，无法在本地执行 `docker compose up` 实测 Caddy 配置；部署前请按第 3 节在目标服务器逐条验证。Caddyfile 的 `request_body { max_size ... }` 需要 Caddy **2.10+**（compose 已固定 `caddy:2.10-alpine`）。

---

## 10. 升级 / 变更提示

- Gateway 镜像仅包含 `services/oast_gateway/`；升级时 `docker compose up -d --build` 即可，数据在命名卷中保留。
- `Caddyfile` 挂载为只读；修改后 `docker compose restart caddy`，并重新跑第 3 节验证（尤其 `/api/*` 明文 403、HTTP/HTTPS 回调均可、preflight）。
- 修改 `OAST_GATEWAY_PUBLIC_BASE_URL` / token TTL / 上限等环境变量后，需 `docker compose up -d gateway` 重建容器；已存在 token 的 `expires_at` 不会改变。
- 若修改了 Gateway 的 API 字段或新增端点，请同步更新主 QSight relay provider（`qsight/core/oast_providers/relay.py`）与本 README 第 7 节。
