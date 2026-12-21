# 91 · 网关 system 行为实测与"静默截断"修复

> 用一个三组对照实验把 `ai.000550.xyz` 的 system 行为测清楚，再顺着它找到
> 一个更隐蔽的问题：**截断但不报错**。

---

## 1. 网关不是"丢弃 system"，是**用自己的默认 system 顶掉你的**

三组对照（`tools/_probe_system.py`）：

| 组 | 输入 | 输出 |
|---|---|---|
| A | `system="你是规划者，只输出 JSON"，user="现在开始。"` | `"好的，告诉我想让我做什么"` —— 完全不知道自己是规划者 |
| B | 把同样的 system 合并进 user | `{"role":"planner","done":false}` ✓ |
| C | **只有 system，没有 user** | `"Understood. How can I help?"`，reasoning 里写着 `Actual message: "You are a helpful assistant. Respond in the user's language..."` |

C 组是决定性证据：模型看到的是网关的**默认 system**（`You are a helpful assistant...`），
我们的 `你是 QSight 的规划者…只输出 JSON` 一个字符都没进去。

所以准确说法是：**网关把调用方的 system 整段替换成自己的默认 system**，而不是丢掉。
这意味着任何通过 system 传递的角色与输出契约全部失效。

A 组的输出形状（"好的，告诉我你想让我做什么"）和数据里 planner 产出
"项目管理规划"完全对应 —— 这条因果链确认闭环。

---

## 2. 修复链路已验证生效

```
probe.respects_system() = False        # 正确识别
probe.should_merge()     = True        # 自动合并
resolve_model(...) → SystemMergeModel  # 包装生效
_merge([System, Human]) → [Human("SYS-MARKER\n\nUSER-MARKER")]   # 无残留 SystemMessage
```

端到端（`tools/_check_planner_e2e.py`，走真实 router）：

```
{"done": false, "phase": "recon", "note": "...",
 "intents": [
   {"summary": "对 http://10.0.181.137/ 抓取首页与响应头…", "technique": "HTTP指纹识别", "done_when": "…"},
   {"summary": "对 http://10.0.181.137/ 探测常见目录…",     "technique": "目录枚举",     "done_when": "…"},
   {"summary": "扫描 10.0.181.137 全端口…",                "technique": "端口扫描",     "done_when": "…"}]}
```

合法 JSON、`phase` 与 `technique` 都被正确填写 —— 说明 docs/90 新加的字段在真实网关上能落地。

---

## 3. 顺带挖出的真问题：**8000 tokens 不够，而且截断是静默的**

用真实规模的态势（27717 字符 ≈ 13.8k prompt tokens，与历史 7800 同量级）重放 4 次：

```
[1] completion=9639  reasoning=9299   content=794  意图=4
[2] completion=11760 reasoning=11366  content=900  意图=4
[3] completion=7991  reasoning=7679   content=672  意图=3
[4] completion=4789  reasoning=4475   content=729  意图=4
```

**reasoning 占 completion 的 96%。** 两次超过 8000 —— 上限设 8000 时那一半请求会被砍。

更糟的是砍法：

```
截断的 JSON = '{"done": false, ..., "intents": [{完整}, {"summary": "对 http://h/b 试路径穿越", "done_wh'
→ _parse_json 仍能救回 1~2 条完整意图 → 返回一个"看起来正常"的 dict
```

**`data` 非空 → 旧逻辑不重试 → 这一轮的其余意图被静默丢弃。**
这是"每轮只派 3~4 条意图"的另一个来源（原先归因为模型保守，不对）。

### 三处修复

1. `planner_max_tokens` 8000 → **20000**（实测峰值 11760，留余量）
2. `task.py` 的重试条件从 `if not data` 改为 `if not data or finish_reason == "length"`，
   并新增 `_keep_best()`：两次尝试取**意图更多**的那个，避免用残缺结果覆盖完整结果
3. `llm_records` 新增 `finish_reason` / `max_tokens` 两列 —— 以后再遇到这类问题，
   直接查表，不用靠 token 分布反推

### 空响应的精确机制（cap=1200 对照实验）

```
cap=1200 → completion=1200  reasoning=1200  finish_reason='length'  content 长度 = 0
cap=8000 → completion=6438  reasoning=6090  finish_reason='stop'    content 长度 = 622
```

思维链把额度吃满 → content 空串。这就是历史 46% 空响应的全部原因。

---

## 4. 修复后复测

```
planner_max_tokens = 20000
[1] JSON ok  completion=5720  reasoning=5441  content=614  意图=3
[2] JSON ok  completion=6061  reasoning=5700  content=830  意图=4
[3] JSON ok  completion=8834  reasoning=8512  content=762  意图=4
[4] JSON ok  completion=5015  reasoning=4755  content=614  意图=3
空响应 0/4，可解析 4/4
```

---

## 5. 这次验证里值得记住的三件事

1. **"能解析"不等于"没被截断"**。`_parse_json` 的容错（救回完整部分）反而掩盖了截断。
   凡依赖"解析成功"做判断的地方，都要同时看 `finish_reason`。
2. **推理型模型的上限要按"reasoning + content"算**，不能按"我要多少正文"算。
   同一个请求 content 只有 700 tokens，completion 却要 11760。
3. **网关行为要用实验确认，不能靠"带 system 返回空"这种单点现象下结论**。
   如果只看 A 组会以为"system 被丢弃"，实际是"被替换成默认值"——两者的修法不同
   （前者可以把 system 挪到 user，后者还必须意识到模型会带着网关的默认角色说话）。

---

## 复现脚本

| 脚本 | 用途 |
|---|---|
| `tools/_probe_system.py` | 三组对照，判定网关 system 行为 |
| `tools/_check_merge.py` | 验证 probe → SystemMergeModel → `_merge` 链路 |
| `tools/_check_planner_e2e.py` | 走真实 router 的端到端 planner 调用 |
| `tools/_probe_bigprompt.py` | 大 prompt 下的空响应率与 completion 分布 |
| `tools/_probe_finish_reason.py` | cap 是否生效 + `finish_reason` 是否可读 |

回归：`tests/test_truncation_is_silent.py`（3 条）。
全量 `pytest tests` → **376 passed**。
