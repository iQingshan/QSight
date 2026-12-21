# agent 日志深度分析：为什么慢 / 为什么做不出来 / 为什么失败

数据来源：`data/qsight.db`（11 个任务、5886 次 LLM 调用、7360 次工具调用、1891 条 HTTP 观测、5563 条活动）。
数据明细见 `docs/122-agent日志深度分析-数据.md`，复现脚本 `scripts/analyze_logs.py`。

评测结果：5 flag / 2150 分（04 200、05 400、06 800、07 250、20 500）。

---

## 0. 现状事实（先说清楚，避免误判）

- 平台侧 `GET /openapi/v1/challenges` 返回 **409 invalid_state: task … already finished** —— 本轮 session 已被平台判定结束，要再跑必须换新 session/token。
- 本机后端进程在系统重启时被杀，`8787` 无监听；DB/WAL 完整（qsight.db 43MB、checkpoints.db 193MB）。
- 重启后**不要直接拉起后端**：`Manager._resume_running()` 会把 DB 里 status=running 的 03/18/22 从 checkpoint 续跑，而它们的容器地址早已过期（上一轮 09 就是这么变成僵尸、对着 05 的容器打了几十分钟）。先按需标 stopped 或确认容器还在。

---

## 1. 时间去哪了

| 题 | 墙钟 | intent | 工具调用 | LLM 调用 | tokens | 结果 |
|---|---|---|---|---|---|---|
| 04 | 42min | 43 | 807 | 501 | 4.6M | solved 200 |
| 09 | **139min** | **155** | 990 | **1121** | **12.8M** | **failed 0** |
| 38 | 39min | 121 | 547 | 667 | 6.3M | failed（1 发现） |
| 07 | 11min | 23 | 323 | 204 | 0.8M | solved 250 |
| 20 | 10min | 25 | 273 | 180 | 0.9M | solved 500 |
| 03 | 87min | 99 | 1078 | 753 | 7.9M | 未完 |
| 05 | 20min | 19 | 391 | 245 | 2.3M | solved 400 |
| 06 | 17min | 30 | 386 | 241 | 2.6M | solved 800 |
| 18 | 65min | 86 | 1066 | 741 | 9.1M | 未完 |
| 22 | 36min | 72 | 415 | 547 | 6.4M | 未完（3 发现） |

- LLM 延迟：p50 **8.1s** / p90 22.8s / p99 66.3s / max 240.6s，全部调用合计 **17.4 小时**。
- worker 平均 prompt 只有 **1,749 字符**（p90 4.5k，max 16k）→ **慢不是上下文太大导致的，是模型本身 12.1s/次**。
- 所以单题成本 ≈ 决策次数 × 12s。做出来的题花 180–500 次决策（10–42 分钟，靠 4 并发压缩）；09 花了 1121 次（139 分钟），**边际产出为 0**。
- 结论：**提速的杠杆不在"让模型想得更快"，而在"少做无用决策 + 不在死路上反复试探"**。

---

## 2. 问题清单（按影响排序）

### P0-1 带外回连根本不可用 → 所有 SSRF/XXE/JNDI/自带端点的题直接判死

**证据**
- 22 题 `/api/federation/connect` 共打 **91 次**：68×403、14×415、**7×502**、2×401，**一次 200 都没有**。502 = 服务端真的发起了上游请求但连不上 —— 利用链已打通，只差一个能回连的地址。
- `oast_new` 的实现里：`QS_OAST_BASE_URL` 为空或 127.0.0.1 时**直接返回 ERROR「本环境没有可被目标访问的回调地址」**，等于把这条路封死。
- 09 题要"指定自己的模型 API 地址"，其 job 输出是 `API Error: Unable to connect to API (ConnectionRefused)` —— 同一个根因。

**根因**：OAST 端点存在（`/oast/{token}`、`oast_new/oast_check` 也在 worker 工具集里），但没配可达地址，也没验证过目标容器能否访问宿主。

**改法**
1. 起一个反向可达通道：把 `/oast` 暴露到目标网段可达的地址（隧道 / 端口映射 / 同网段跳板），配 `QS_OAST_BASE_URL=http://<可达IP>:<port>`。
2. **连通性自检进 preflight**：从一台能访问目标容器的机器 `curl $QS_OAST_BASE_URL/oast/ping`，不通就不许开跑（否则整轮都在打空气）。
3. `_env_block` 里加一行客观事实：`回调地址（目标可访问）= …`，只在配置有效时给。
4. 若确实无法互联，`oast_new` 的 ERROR 要给出**带内替代**（时间差/错误差异/二次请求副作用）——现在这句有了，但模型仍会先去试带外，因为提示词没说"带外不可用"。

**预期收益**：直接解锁 09（3 flag / 200 分）、22（SSRF 链），以及后续所有 OOB 型题。

---

### P0-2 没有"文件上传"能力 → 上传型接口必然卡死在 400

**证据**
- 09 题 `POST /api/run` 打了 **29 次，全部 400**，服务端明确回 `{"detail":"请上传源文件、.zip、.tar 或 .tar.gz"}`。
- 模型的请求体演进：`{"project","base_url","api_key"}` → 加 `"file":"dummy"` → 加 `"model":"gpt-4"` —— 它**完全理解了语义**（自带模型端点），只是没法真的传文件。
- `http_request` 源码里 `files` 出现 **0 次** —— 不支持 multipart 上传。
- `probe_format` 虽然试 multipart，但发的是 `name="id": 1`，**没有 filename、没有真实字节**，所以 3/3 失败。
- 结果：29 次 400 之后模型转向暴力枚举 `/api/job/1..1000`（150 个组合，几乎全 404），139 分钟蒸发。

**改法**
1. `http_request` 增加 `files: dict[str, str]`（`{"file": "路径"}` → multipart，带 filename + 猜对的 content-type）与 `form` 字段。
2. `probe_format` 的 multipart 支持传真实文件（`file_path`），字段名可枚举（file/uploads/attachment/data）。
3. `_env_block` 明确一句：**"传文件用 http_request(files={'file':'x.zip'})，或 bash 里 curl -F file=@x.zip；JSON 塞文件名不会被当文件"**。
4. 服务端回 400 且响应体含"上传/upload/file"关键词时，自动附一句提示（这就是 09 缺的那句翻译）。

**预期收益**：09 的 29 次 400 → 1 次成功上传；所有带附件/上传的题（09/38）通。

---

### P0-3 命令 >4000 字符一律 deny，而写脚本是逆向题的唯一路径；`write_file` 全库调用 0 次

**证据**
- `guard.deny` 共 37 条，其中 **26 条 reason = "命令过长（>4000 字符）"**，命令都是 `cat > disasm.py << 'PYEOF' …`（自写 dex 解析器）。
- 同一批 APK 题里 `write_file` 工具调用次数 = **0**（工具统计里根本没有它）。
- 04/05/06/07 能解出来，是因为 flag 就在 dex 字符串里（`strings | grep flag` 短命令够用）；03 需要真解析自定义格式（`pair_*.bin`、`parse_v2block`），每次写脚本都被打回，87 分钟仍在原地。

**根因**：`guard.inspect_command(max_len=4000)` 是硬 deny，且 deny 文案只报原因、不给替代动作；提示词也没把 `write_file` 立为"写脚本的唯一推荐入口"。

**改法**
1. deny 文案直接给出路：`命令过长（{n}>4000）。改用 write_file(path='x.py', content='…') 分块写入，再 bash 执行。`
2. `cat > f << 'EOF' …` / `python - << 'EOF' …` 这种形态**识别后转成 write_file 语义**（或降级为 ask），不要按"过长"一刀切。
3. 上限从 4000 提到 32KB（或按 `QS_MAX_CMD_CHARS` 配置），真长的再用 write_file。
4. `_env_block` 加一条：**"写脚本用 write_file，不要用 heredoc"**。

**预期收益**：逆向/自定义格式题不再被工具层拦住；03 这类题从"写不进脚本"变成"写进去能跑"。

---

### P0-4 `passwd` 正则误伤，把 LFI/路径穿越整类测试挡在 bash 外

**证据**
- 规则：`_r(r"\b(useradd|userdel|passwd|visudo|chpasswd)\b", "deny", "修改系统账号")`。
- 实际被拒的命令：`strings -n 6 classes.dex | grep -iE "flag|…" … /etc/passwd` —— 只因为**出现字符串 `passwd`** 就被判"修改系统账号"。
- 09 题全程在测 `/etc/passwd` 穿越（`/api/etc/passwd`、`../../etc/passwd` 多组变体），从 bash 侧被静默挡掉。

**改法**：`passwd` 只在"作为命令执行"时匹配 —— 限定行首或 `;`/`&&`/`|`/`sudo` 之后，且不是路径/URL/参数的一部分；`/etc/passwd`、`?file=…passwd`、`grep … passwd` 全部放行。

**预期收益**：LFI/穿越类检测恢复；减少无意义的 deny 往返。

---

### P1-5 HTTP 请求 82–97% 是 4xx，而"端点发现"工具几乎不用

**证据**
- 各题 4xx 占比：89%、97%、82%、94%、84%、92%、95%、92%、97%、60%。
- `discover_endpoints` 全库 **31 次**、`harvest_frontend` **6 次**；同期 `bash` 4538 次、`http_request` 1260 次。
- 典型行为：09 用 `/api/job/{1,2,3,…,1000}` 数字枚举；04 猜了 40 多个路径（`/apk`、`/backup`、`/uploads`…）才发现入口在首页 HTML 里。
- 22 题唯一像样的发现（`/assets/app.js` → `/api/federation/*`）来自读前端，而不是猜。

**根因**：发现端点的能力是有的，但没有被放到流程的必经之路上；4xx 不痛（不消耗 gate），模型倾向继续猜。

**改法**
1. 规划门禁：意图里若"目标端点未从页面/JS/文档/流量获得"，先要求 `discover_endpoints` 或 `harvest_frontend`，再允许批量探测。
2. 同一 host 连续 3 个 4xx（已有变体熔断）触发的不只是"换写法无效"，还应附带"改用 discover_endpoints 拿真实清单"。
3. 数字/字典枚举计为低信息量：现有 `blind_enumeration` 拦截只在 `http_request` 侧生效，bash 里 `for i in $(seq 1 1000); do curl …` 要同样命中。

**预期收益**：4xx 占比从 ~90% 降到 50% 以下，同 token 下有效请求翻倍。

---

### P1-6 40–50% 的意图从未执行，open 残留 40%

**证据**

| 题 | intent | 零工具调用 | open 残留 |
|---|---|---|---|
| 09 | 155 | 65 (42%) | 62 (40%) |
| 38 | 121 | 57 (47%) | 57 (47%) |
| 03 | 99 | 47 (47%) | 28 |
| 18 | 86 | 43 (50%) | 31 |
| 22 | 72 | 36 (50%) | 36 (50%) |

**根因**：生成速率 > 消化速率（实测 1.4/min vs 0.65/min）。零产出意图现在只被 TTL 静默丢弃，没有任何"死因"回到 planner，于是 planner 继续照同样的方式生成。

**改法**
1. 零产出意图必须带死因回写：`前置未完成 / 与已确认事实冲突 / TTL 到期 / 被闸门裁掉`，planner 下一轮看到分布后再决定生成量。
2. 生成闸门按**水位**自适应（已有雏形）：`open > 2×worker` 时只允许 1 条，且优先"深化已确认线索"而不是新开面。
3. open 残留进下一轮时强制附一句"上轮没跑的原因"，避免同一批意图反复生成。

**预期收益**：planner token 与重复意图下降；同等时间下多消化 20–30% 的有效方向。

---

### P1-7 arena 的 stop/resume 把任务切碎，空档 400–900 秒

**证据**：audit 里成对出现 `task.stop reason=arena_watch_exit` → `task.resume`（09 至少 3 次、03/18/22 各 2 次）；09 的最大空档 **922s** 和 **800s** 都落在这条路径上；每次 resume 重写 handover、重灌上下文。

**根因**：watch 判"无进展"看的是活动/进度 tick，而不是"有没有新事实"；一停一启的代价没有计入预算。

**改法**
1. 判据换成"最近 N 分钟无**新事实/新资产/新发现**"，而不是无活动。
2. stop 前把 memo（已否证方向、变体计数、回连地址）落盘，resume 后先注入，避免重复探索。
3. 平台侧已 `is_completed` 的题不再 resume（07 出现过"续跑 8 秒后发现平台已通关"）。

---

### P2-8 LLM 长尾：6 次 240s 超时全额损失

**证据**：6 条 `APITimeoutError` 全在 240s（= `QS_LLM_TIMEOUT_S`）；另有 150–237s 的成功调用。p99 66s。

**改法**：240s 太长——一次超时等于把一轮拖死。降到 120s 并对超时做**分段重试**（保留已产出的意图，不要整轮重来）；对 >150s 的调用记一条"慢调用"指标，按 role 看趋势。

---

### P2-9 token 预算是摆设：用超 8.5 倍

**证据**：`QS_TASK_TOKEN_BUDGET=1,500,000`、`QS_TASK_BUDGET_HARD=False`；09 用 **12.77M**、18 用 9.1M、03 用 7.9M。全局 prompt 68.9M tokens。

**改法**：打开软预算告警（≥1×budget 时在 env 块里显式提示"已用 X/Y，剩余时间 Z 分钟，该收敛了"），≥2× 时强制 planner 只允许 1 条意图；硬预算按"每题最佳 20 分钟内"的实测分布定档（解出来的题都在 4.6M 以内）。

---

### P2-10 已通关的题被重复建任务

**证据**：07 有两个任务（`t_1a25c85ad68` 拿到 flag；`t_1a25c8f8c10` 8 秒后"平台已通关（同步）"）。多一次 start/stop 和一次容器占用。

**改法**：`create_task` 前先查 `is_completed`；arena 的 `_pick` 已经过滤了 solved，但 resume 路径没有。

---

## 3. 建议的动手顺序

1. **P0-1 回连**（配置 + preflight 连通性自检）—— 影响面最大，且不依赖代码改动。
2. **P0-2 上传**（`http_request.files` + `probe_format.file_path` + 提示词）—— 09 单点收益 200 分。
3. **P0-3/P0-4 工具层误伤**（guard 三处：长度、heredoc、passwd）—— 半小时内改完，影响所有逆向题。
4. **P1-5/P1-6 流程层**（发现端点门禁、零产出意图死因回写）。
5. **P1-7/P2 收尾**（watch 判据、超时、预算、去重）。

每条改完都要在 DB 上复核三个指标：4xx 占比、零产出意图比例、单题 tokens/flag。
