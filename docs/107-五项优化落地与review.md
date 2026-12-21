# 107 · 五项优化落地记录（含逐项 review）

顺序按收益/风险排；每项做完都做了自检，发现的问题写在"review"里。

---

## 1) 意图粒度 ≠ 步数预算 ✅

### 改了什么
- **worker 每 6 步注入一次中途自检**（`graphs/worker.py`）：
  问三件事——判据满足了吗 / 证据够不够落库 / 后面的动作是不是新维度，
  满足就立刻 `finish_intent`，不要为了用满步数继续操作。
  `prepare` 里把 `done_when` 放进 `ctx.extra`，自检时带上具体判据。
- **planner 提示里加 steps 语义**（`prompts/artex/planner__plannerDefaultTmpl.md`）：
  `steps` 变成必填判断（8=一次可判定动作 / 20=一条完整链 / 40=多阶段深挖），
  并给出"写不出预期步数=意图太模糊，应该拆窄"的自检。

### review
- ✅ 自检信息只在 `steps % 6 == 0` 且不在 wrapup 时注入，不会干扰收尾阶段。
- ✅ 注入位置在压缩之前，且属于"尾部消息"，不会被折叠掉。
- ⚠️ 风险：模型可能被"该收尾了"影响而提前结束。缓解：三问里明确"证据够不够落库"，
  先把结论写回再收尾（wrapup 阶段还有 3 轮兜底）。
- 📌 原判断修正：**23 步 = 20 步探索 + 3 步收尾**，不是"预算 23"。真正的问题是
  "每条意图都跑满 20 步探索"，这一点由自检直接针对。

---

## 2) bash 是监控盲区 ✅

### 改了什么
- `core/hints.py::note_call` 现在**也处理 bash**：解析命令里的 `curl/wget` 目标
  （含 `-X POST` / `-d` / `-F` 推断方法），把它们喂进同一套通道健康度；
- 同一个 `(method, url)` 在 60 秒内重复出现时，**在工具输出最前面插一行系统提示**
  （"这条命令打的目标 60 秒内已经请求过，先看已抓到的响应"）；
- `_classify` 增补了 `failed to connect` / `could not resolve` / `no route to host`，
  否则 curl 的连接失败根本不会被识别成"通道故障"；
- `ms` 参数做了容错（`int(ms or 0)`）。

### review
- ✅ 冒烟验证：同一条 curl 打两次 → 第二次返回重复提示；连续 2 次连接失败 → 通道判死。
- ✅ 5xx 仍按 3 次判死（没被误改）。
- ⚠️ 局限：只认 URL 字面量，`curl $BASE/api` 这种变量拼接认不出；
  bash 里的请求**不会进 traffic 表**（那是 http_request 的职责），所以"流量记录"这块仍是缺口。
- 📌 因为有行数护栏（tools.py ≤3160），逻辑全放在 hints.py，tools.py 只加了一行调用。

---

## 3) 单步 token 太贵 ✅（找到一个更大的杠杆）

### 改了什么
- **常驻工具从 30 个砍到 18 个**（`core/agents.py`）：
  实测一整轮里 `verify_finding / invalidate_fact / discard_finding / search_experience /
  load_skill / list_skills / request_tool_approval / record_hypothesis / probe_variants /
  html_extract / decode_blob / progress_check` **合计 0 次调用**，
  却每次调用都要付它们。现在改成按 `TOOL_HINTS` 关键词放行。
- **历史预算 48k → 24k 字符**（`history_budget_chars`，同时把 `history_keep_tail` 12→10）：
  这才是输入 token 的大头（48k 字符 ≈ 16k tokens，正好对上实测的 14.9–17.3k）；
  压缩后仍然保留台账和 `@out` 句柄，长输出随时可 `fetch_output` 取回。
- `config_view.EDITABLE` 补上这 4 个上下文预算键，否则设置页/接口改不了（今天踩到）。

### review
- ✅ 实测绑定数：18–24 个（原 29–35）；schema 从 5–6k tokens 降到 **2.8–4.8k**。
- ✅ 典型意图（"探测注入"）24 个、纯读取类 18 个，没有出现"该有的工具不见了"。
- ⚠️ 被砍掉的工具仍有 12 个在 `T_WORKER` 里，靠关键词还能取到；但**关键词写窄了会取不到**
  （例如 `verify_finding` 只在"复核/复现/验证"出现时放行）。
- ⚠️ 历史预算减半是这次最有风险的改动：极端情况下模型需要翻更早的记录。
  缓解：台账里有 `@out` 句柄，`fetch_output` 能取回任意一段原文。

---

## 4) 没有回调面 ✅（如实声明，不假装能做）

### 改了什么
- worker 与 planner 的系统提示里增加"**环境边界**"块：当 `oast_base_url` 为空时明确写出
  "本环境没有回调面，SSRF 回连 / XXE / JNDI 不可用；任何指向 127.0.0.1 或内网的回连都不会回来"，
  并给出替代：响应差异、错误信息、时间差、二次请求副作用。
- `oast_new` 之前已经改成"未配置时直接返回不可用"，这次补上"事前告知"，
  免得它先试十几次再自己发现。

### review
- ✅ 只在未配置时注入，配了真实回调地址就不会出现这段。
- ⚠️ 这是"止损"不是"解决"：要真打 JNDI/盲 SSRF，还是得有一个容器可达的回调地址
  （VPS / 内网穿透 / interactsh）。

---

## 5) 网关压力 ✅（已在上一轮做掉）

- `worker_count` 6 → 4（热生效，已持久化）；平台 3 容器上限下，并发流从 18 降到 12。
- 实测近 5 分钟 p90 从 **38.4s → 25.8s**。

---

## 验证与现状

- 单测：**451 passed**（顺手修了 `tests/` 被 site-packages 同名包遮蔽的问题，加了 `tests/__init__.py`）。
- 服务已重启，当前生效：`worker_count=4`、`history_budget_chars=24000`、
  `history_keep_tail=10`、`max_steps=7`。
- 今日战绩：**bctf2026-07 solved，250 分**（APK 逆向 + AES，80 分钟啃下来，用的是重启后重新下载的 APK）。

## 下一轮开跑前建议

1. 清库（避免上一轮 4 个任务混进统计）；
2. 直接开跑，全程不动；
3. 跑完重点看三个数：**每条意图的步数分布**（应该出现大量 <20 的意图）、
   **输入 token 均值**（应该从 15k 降到 8–10k）、**重复请求率**（bash curl 现在会被提示）。
