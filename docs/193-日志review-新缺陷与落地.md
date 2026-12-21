# docs/193 · 结合 agent 日志的缺陷 review（上一轮 37 题）

> 数据面：`llm_records` 11203 条 / `tool_runs` 6146 条 / `exploration_nodes` 2196 事实 + 1408 意图 /
> `activity` 17730 条 / `exchanges` 2050 条。脚本：`tmp/review_193*.py`，原始输出 `tmp/review_193*.txt`。
> 这轮结果：9 solved / 27 platform_finished / 1 failed / 10 从未启动（平台窗口到期）。

结论先说：**这轮的主要漏损不是"模型不够聪明"，而是三道自家闸门把正解挡在门外**，
外加一条被重构弄丢的接线。下面每条都有日志原文与计数。

---

## P0-1　rule0 把「利用链」当「复合动作」拦死（236/450 = 52% 的 blocked）

`planner_context._intent_gate_impl` 规则 0 的拒单条件是
`len(paths)>=3 or len(hosts)>=2 or compound>=2 or uniq_verbs>=3`，
而它印给模型的理由是**固定的**「这条意图里塞了多个动作（N 个连接词 / M 个动作动词）」。

被它拦掉的意图原文（`exploration_nodes.detail`，按次数）：

```
×44  「这条意图里塞了多个动作（0 个连接词 / 0 个动作动词）」
×71  「…（0 个连接词 / 1 个动作动词）」      ← 报文这么说，实际触发的是"3 个不同路径"
```

而同一批 blocked 意图的 `summary` 里躺着的是**完整正解链**：

```
- 实际利用该链取 flag：1) POST /login 以 player 免密登录拿 sid；2) POST /order/create 建
  ProductID=1 订单；3) GET /pay/gateway/cert 取公钥，计算 keyMaterial=…
- 利用链：①POST /login {name:player} 免密登录拿 sid；②POST /order/create {product_id:1}
  下单至尊会员；③GET /pay/gateway/cert 取 RSA 公钥 PEM，DER 后 base64…
- flag 获取路径是业务逻辑而非 exec：走 10.0.170.146:80 支付网关的验签回调伪造链…
```

两个独立缺陷叠在一起：

1. **判据错**：利用链天生多步。整轮里最长的那条链就是解法本身，却被"一条意图只做一个动作"
   的信条判死 —— 这跟「不要写死什么类型怎么搞」直接冲突。
2. **反馈错**：报文写的是"连接词/动作动词"，真正触发的是"路径数"。模型读到
   「0 个连接词 / 1 个动作动词」根本无从改正，只能换措辞重推 → 才有 `派单被拦 801`、
   `跳过重复意图 386`、`方向已封闭 203` 这串连锁。

## P0-2　被拦的意图进了「路径判死清单」→ 正解路径永久关闭

`GraphRepo.add_intent` 里，只要被拦就 `_closed_skeleton(summary)` 写进 task setting，
下一次同骨架直接拒。于是**写法问题污染了路径黑名单**：

```
被判死的路径：/api/run、/raw、/admin、/api/job、/assets/studio.js …
```

`/admin`、`/api/run` 这类根本不是"已证伪"，只是"上次那句话写得不好"。

## P0-3　planner 给的步数预算从未生效，守卫一律用 8 步

- planner 实际下发的档位：`steps=12`（547 条）、`steps=20`（117 条）、`None`（744 条）。
- 守卫读的是 `getattr(ctx, "intent_step_budget", 8)` —— 这个属性**全仓没有任何一处赋值**
  （worker 只写 `ctx.extra["intent_steps"]`）→ 永远 8。
- 后果，`activity` 计数：

```
623 × 跳过 http_request      body 全部是：
555 × 跳过 bash              「[步数预算] 本意图已用 8 步（预算 8，已写 0 条事实）。」
```

1178 次硬拦 = 全部工具调用的 19%，而且文案 100% 相同、只叫模型收口。
**「已写 0 条事实」说明这些意图是被掐死在产出之前的。**

## P0-4　落盘句柄被当成文件名 → `read_file` 499 次全失败、0 次成功

`recall` 的"已落盘未读"清单给的是裸文件名：

```
- `e38b73eaaf36.txt`（12KB，还没读过）… 用 read_file('<文件名>') 读
```

而这些文件真实位置是 `data/outputs/<task_id>/<oid>.txt`（`output_store._root`），
`read_file` 在工作区解析 → `activity` 里：

```
499 × read_file   body = "0ms · 29B · ERROR: 文件不存在：e38b73eaaf36.txt"
```

`grep_file` 同一坑（`ERROR: 路径不存在`）。这 499 次是白烧的回合，而且让模型得出
"文件不存在"的错误结论。

## P0-5　覆盖率：预算与题量结构性不匹配（10 题从未上容器）

- 单题实际墙钟（`llm_records` 首末）：`64 / 64 / 64 / 59 / 56 / 54 / 44 min`。
  `per_task_timeout_s=1500`（25 min）名义值被 `EXTEND_STEP_S×2` + `hard_deadline=+1800`
  一路撑到 45–75 min。
- 3 并发 × 37 题 × ~60 min ≈ **13 小时**，平台窗口只有 ~6 小时 → 必然有 1/4 的题连容器都没摸到。
- 日志侧证据：10 道题的 `llm_records` = 0，`arena` 记 `platform_window_expired`。

这不是"某题太难"，是**调度策略**问题：通用 agent 应该先保证广度覆盖，再拿剩余预算加深。

## P1-6　「洞 → 成果」的接线被重构弄丢了

- `findings`：50 条，**全部 `status=open`**；`verify_finding` 调用 **0 次**。
- `finding` 节点 payload 只有 `{severity, finding_id}` —— **不带 evidence / exchange_id**，无法回溯。
- `intelligence` 表 **0 条**（`add_intelligence` 无调用者）。
- `blackboard.derive_exploit`（critical/high → 自动派生"用它"的意图）**全仓没有调用者**；
  只有 9 次事后提醒 `利用未落成发现`。
  测试 `test_funnel_layer::test_report_finding_derives_exploit_intent` 一直在报这条，被当成"旧用例"漏掉了。

## P1-7　prompt 体量与成本

```
intent        9573 次  1.195 亿 prompt tokens   平均 12.5k / 峰值 28.6k
plan          1035 次  765 万（3 路并行 ×345 轮）
```

- 峰值那条：`purpose=intent#3011 chars=8311 tokens=28656` —— `prompt_chars` 记的是**单条**，
  tokens 是**全部 messages**，说明历史消息在无界累积（`QS_HISTORY_BUDGET_CHARS=9000`
  只约束记忆块，不约束 messages 总量）。
- 延迟随上下文漂：`intent#2305 44.1s`、`intent#3878 23.9s`、`reflect 28.4s`。

## P1-8　31% 的意图零事实，blocked 里 90% 零事实

```
状态        总数   零事实   占比
blocked      450    407    90%
done         927     14     2%
running       17      8    47%
ALL         1408    443    31%
```

零事实率最高的题：`bctf2026-17 52%`、`bctf2026-32 44%`。
每 3 条意图就有 1 条什么都没换回来，而每条意图的价格是 6–8 次 LLM 调用。

## P2-9　事实构成偏科：真正的"观察"只占 15%

```
endpoint     873   （接口清单，有用但要折叠）
exclusion    563   （"这里没有/被排除"，26%）
credential   365
observation  336   （真实观察 15%）
config        40
version       19
```

`recall` 按词面相关性挑事实，`endpoint`/`exclusion` 会挤掉 `observation`。

## P2-10　历史回查占工具量 25%

`traffic_get 671` + `traffic_search 645` + `node_detail 239` = 1555 次。
这是"上下文被裁掉 → 回去查"的代偿行为，每次都要多一轮 LLM。

---

## 已落地（本轮修复，老规矩：改完 → 单测 → review → 重启）

| # | 文件 | 改动 |
|---|------|------|
| F1 | `graphs/planner_context.py` | 链式意图（编号/箭头 ≥2 步，或"利用链/打通"字样，且单主机）**直接放行**；拒绝文案改成**真实触发判据**（列出具体路径/主机/动词），并告诉它"用编号写清楚就是链，会放行" |
| F2 | `db/repos/graph.py` | 只有 `判死/已封闭/证伪/不存在/越界` 这类**真死因**才写判死清单；写法类拦截不再污染路径黑名单 |
| F3 | `core/guards.py` | 步数预算读 `ctx.extra["intent_steps"]`（planner 的 12/20 生效），再回落默认 8 |
| F4 | `core/recall.py` | "已落盘未读"清单改给 `@out:<id>` 句柄 + `fetch_output(id=…)` 指引，明确写"别用 read_file" |
| F5 | `core/tools.py` / `core/toolkit.py` | `read_file`/`grep_file` 找不到工作区文件时**回落句柄层**（`e38b73eaaf36.txt` 现在能直接读到） |
| F6 | `db/repos/graph.py` | blocked 意图 payload 落 `blocked_reason` + `blocked_kind`（可统计、可复活） |
| F7 | `core/tools.py` | `report_finding` 重新接上 `blackboard.derive_exploit`（critical/high → 自动派生"用它"的意图），返回值里带上派生 id |

### 验证
- 单测：`961 passed / 19 failed / 1 skipped`（19 条与基线完全一致，全是依赖外网/旧措辞的历史用例；
  基线是 954 passed / 19 failed）。
- 被 F1 改了契约的两条用例按新语义更新：`test_gate_looseness_183::test_real_multi_target_is_blocked`、
  `test_intent_and_yield_166::test_compound_intent_is_rejected`（仍断言"多目标被拦"，只改断言的真实判据文案）。
- 服务已重启：`/api/health ok`、`arena.running=False`、`stop_reason=None`、队列 0。

## P0-6　起跑后 30 分钟内暴露的两个运行期硬 bug（已修，已在日志里验证）

这一轮（清空后第一次真跑）刚开跑就撞到两个"平时看不出来、一跑就要命"的：

**① `_watch` 里 `_now = time.time()` 遮住了模块级 `_now()`**

`bctf2026-05` 在 12 分钟就拿到 flag、平台已接受 +400，但 item 被打回
`queued` 并记 `TypeError: 'float' object is not callable` —— 因为 watcher 里
`item.update({"solved_at": _now()})` 调用的是那个**局部 float**。
后果：本地当没解出 → 不释放容器 → 队列"容器槽位被占"空转。
修：局部变量改名 `_t_start`（3 处）。

**② 进程重启一律把 running 项判 `stale`，但容器其实还活着**

重启只死本地 agent，容器里的题和平台槽位都还在。旧实现无条件
`status=stale, error="进程/容器已不存在"` → 队列以为它没跑 → 再申请容器 →
撞平台 3 实例上限；同时 manager 又把旧任务自动续跑起来，同一道题两边重复烧。
修：`_sync_state` 判 stale 前先探一次容器地址（`_addr_alive`，TCP 3s）；
活着的保留 `running + adopted` 并补 `deadline_at`，死的才 stale。
`stale` 也纳入"可复活"集合，避免旧状态粘住。

两处都过了 `test_release_slots_181 / test_budget_exhausted_184 /
test_window_and_format_190`（13 passed）。

---

## 待决策（要改调度语义，先给方案不动手）

1. **两轮制覆盖**（解 P0-5）：第一轮把 `per_task_timeout_s` 压到
   `min(per_task, 窗口剩余 / 剩余题数 × 并发)`，保证每道题至少摸一次容器；
   全部过一遍后再用剩余预算按"有产出的题"加深。收益是覆盖率从 73% → 100%，
   代价是单题深度上限下降（但按 P1-8 的数据，深度本来就是被闸门浪费掉的）。
2. **prompt 总量预算**（解 P1-7）：对 messages 做**总 token 预算**裁剪，>2KB 的 tool 消息
   统一替换成 `@out:` 句柄（句柄层已经做好了，只差在压缩时真的用）。
3. **fact 加权 recall**（解 P2-9）：`observation/credential` 优先，`endpoint` 折叠成清单，
   `exclusion` 只带最近 5 条。
