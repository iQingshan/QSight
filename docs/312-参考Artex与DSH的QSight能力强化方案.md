# docs/312 · 参考 ARTEX 与 DeepSeek Harness 的 QSight 能力强化方案

参考对象：

- 本地最新 `ARTEX-main`（CHANGELOG 0.7.2 + Unreleased）
- 当前运行 DeepSeek Harness 的 agent/tool/skill 设计文档
- QSight 现有 Python/SQLite/Next 架构

目标：

> 不照搬 ARTEX，不新增漏洞专用工具；把 ARTEX 最新版的**控制不变量**和 DSH 的**薄工具 + 渐进知识 + 隔离子代理**改造成 QSight 自己的模型驱动能力层。

---

## 0. 结论先行

QSight 已经有：

- exploration/asset 双图
- goal / intent / fact / finding
- planner / worker / roles / retriever
- traffic/exchange 记录
- verdict / verify_state / impact_state
- coverage
- skills
- retester

所以不需要重写。

QSight 真正缺的是 ARTEX 最新版已经解决的四类“控制不变量”：

1. **进行中去重，而不是历史去重**
2. **假设有生命周期：open/closed/reopen，关闭要有 reason**
3. **证据有证据强度：bound proof、逐字证据、反事实验证、对抗性 gate**
4. **能力账本：现在持有什么能力、目标还需要什么能力，而不是“又加一个工具”**

DSH 提供的是实现原则：

- 工具少而通用；
- 详细方法放 skills，按需加载；
- 工具描述讲行为，不讲实现；
- 输出有边界，细节通过 handle 回取；
- 独立验证用隔离子代理/独立上下文，不让原发现者自己证明自己。

---

# 1. ARTEX 最新版最值得借鉴的五个点

## 1.1 duplicate_intent：只去重“在途”意图

ARTEX `agent/duplicate_intent.go`：

- 只有 `open / running / paused` 的意图算 duplicate；
- `done / exhausted / blocked / deleted / cancelled` 不是 duplicate；
- 已完成方向由 planner 的 `recent_done` 规则判断，不是被历史去重键永久封死；
- 同方向判断还要同 target（asset overlap / shared parent）。

QSight 现状：

- `_intent_key` 把所有历史 summary 放进 `existing_keys`，永久跳过；
- 实测 hfyz：
  - `#21354` Shiro query 测试
  - `#21505` Cookie/deleteMe 后续意图
  - 被“跳过重复意图（与已有意图同手法同目标）”误杀
  - `#21505` 最后 expired。

适配 QSight：

```text
只对 open/running/blocked 重复拒绝；
done 的方向放进 recent_done 视角，由 planner 决定是否重开；
重开必须带 new_evidence 或新的 acceptance；
不能用同一个自然语言 key 封死历史。
```

## 1.2 hypothesis ledger：假设不是一次性记录

ARTEX `agent/hypothesis.go`：

- `upsert_hypothesis`
- 状态 open / closed
- closed 必须有 close_reason
- closed hypothesis 的变体默认被阻止
- 重开必须同时给 `new_evidence` + `reopen_reason`

QSight 现状：

- 有 `hypotheses.py`（从题面线索 seed）
- 有 `record_hypothesis` 和 `_settle_hypothesis`
- 但没有 ARTEX 这样的：
  - close_reason 必填
  - closed guard
  - reopen 证据门槛
  - 方向匹配

适配 QSight：

- 不新增 `upsert_hypothesis` 工具；
- 扩展现有 `record_hypothesis` / `finish_intent`；
- 用 QSight 已有 `exploration_nodes(kind='hypothesis')` 存：
  ```json
  {
    "status": "open|closed",
    "close_reason": "...",
    "direction": "shiro rememberme",
    "new_evidence": "...",
    "reopen_reason": "..."
  }
  ```
- 新意图若命中 closed hypothesis：
  - 无新证据：拒绝/改派
  - 有新证据：重开并记录理由

## 1.3 capability ledger：能力是“我能做什么”，不是“我用了什么工具”

ARTEX `agent/capability.go`：

- capability 字段：
  - holder（谁）
  - verb（能做什么）
  - object（对什么）
  - precondition
  - evidence / confidence
  - proving finding/fact/traffic refs
- 状态：
  - held：已经拿到
  - required：目标需要但还没有
  - closed：已证明不可达
- intent 可以声明 `consumes` / `gains`
- 不能消费 closed capability

对 QSight 的价值：

- 不再以“SSTI 工具/Shiro 工具”表达能力；
- 用模型可理解的一般攻击能力：
  - 匿名读取登录页
  - 已确认 admin 会话
  - 模板表达式可求值
  - 命令执行可回显
  - 可跨租户读对象
  - 可写文件
  - 有 Shiro rememberMe 解密错误 oracle

适配 QSight：

- 第一版不新增新工具；
- 用 `exploration_nodes(kind='fact', subtype='capability')` 或现有 `capabilities.py` 扩展；
- 在 planner 上下文展示：
  - held capabilities
  - required capabilities
  - missing preconditions
  - closed capabilities
- 目标链先检查 required capability 是否 held；
- 不把 capability 当成 permission（权限仍由 scope/policy 管）。

## 1.4 evidence/proof：证据强度和逐字引用

ARTEX 最新版：

- finding `poe_level` 0–4；
- `proof_basis`：
  - executed-live
  - executed-lab
  - static-analysis-unexecuted
- `evidence_quotes` 必须是绑定 response 中的逐字文本；
- `verified` 要求：
  - bound proof/response
  - 至少 L3 / POE>=3
  - quote verbatim
- `record_fact` 的 evidence 不能是模型自己写进 tool input 又读回来的内容；
- 对抗性 gate：
  - reachability
  - preconditions
  - downstream controls
  - scope
  - simpler explanation

QSight 现状：

- 有 verify_state / impact_state / traffic_refs / report
- 本轮已增加 verify_finding 的 positive/negative/oracle
- 但还缺：
  - POE / proof_basis 分层
  - 逐字 quote 校验
  - fact 证据不能来自自己写入的输入
  - 对抗性五轴 gate 的系统化

适配 QSight：

- findings 增加：
  - `proof_level`（或 `poe_level`）
  - `proof_basis`
  - `evidence_quotes`
  - `counterevidence`
- `verify_finding`：
  - verified 必须：
    - 有 positive/negative/oracle（已落）
    - quote 可在 traffic_refs/证据原文中逐字找到
    - impact 有状态/会话/数据变化
  - 仅反射/差异/版本匹配不能 verified
- `record_fact`：
  - evidence 只在工具真输出中匹配，不能匹配模型自己写入工具输入的文本
  - 至少所有非空 evidence 行都来自同一工具结果
- 对抗性 gate 放 prompt + 独立 verifier，不做成 vuln 专用工具。

## 1.5 独立 retest / 对抗性复核

ARTEX：

- retester 是独立 agent；
- 重新运行 finding，结果 reproduced / fixed / cannot confirm；
- 原始证据保留；
- 新版本/修复条件可选。

QSight 现状：

- 已有 `retester.py`
- 但复核容易同上下文“复读原证据”。

适配 QSight：

- verifier/retester 使用**独立子代理上下文**；
- 输入只给：
  - 待验证 claim
  - 最小请求
  - traffic_refs
  - controls 要求
- 不给原 worker 的推理链；
- 输出：
  - reproduced
  - not_reproduced
  - counterevidence
  - proof_level
- 只有 reproduced + controls + quote 才 verified。

---

# 2. DSH Harness 的实现原则

从当前 DSH tool-design 文档和运行方式中提取：

1. **工具面要小**
   - 工具只提供通用动作；
   - 详细打法在 skills/agent preset；
   - 不要为某类漏洞写一个工具。

2. **渐进式知识**
   - 核心上下文只给最少必要信息；
   - 详细 skill 按需 load；
   - QSight 已有 `load_skill`，应更多用 skill 而非新工具。

3. **工具描述讲行为**
   - 不把内部实现/prompt marker/复杂策略塞给模型；
   - 参数规则放参数描述；
   - 工具描述不要重复 skill。

4. **有界输出**
   - 大量详情用 handle/evidence id；
   - 先返回摘要，再按需取；
   - 减少上下文爆炸（hfyz 295 HTTP/10M、hfsz 13M）。

5. **隔离子代理**
   - 验证/红队/第二意见用独立 agent；
   - 主 agent 不自己证明自己。

6. **目标持久化**
   - 目标不是一次 prompt，而是持久控制状态；
   - QSight goal_engine 已在此方向，应保留。

适配 QSight：

- 不新增 vulnerability tool；
- skills 作为知识卡；
- subagent/role 做独立 verifier/retester；
- 大响应走 handle/traffic_ref，不把全文都塞进上下文；
- 所有证据链使用 id，不复制长文本。

---

# 3. QSight 具体适配表

| ARTEX 概念 | QSight 现有位置 | 适配方式 |
|---|---|---|
| duplicate_intent.go | `qsight/graphs/task.py` `_intent_key` / `existing_keys` | 只去重 in-flight；done 放 recent_done；允许有证据重开 |
| hypothesis.go | `qsight/core/hypotheses.py`、`toolkit.py::record_hypothesis` | 增加 close_reason/reopen evidence/closed guard |
| capability.go | `qsight/core/capabilities.py`（现为发现闭环） | 增加 capability subtype/ledger；不新增漏洞工具 |
| finding_workflow / POE | `qsight/core/tools.py::verify_finding`、`findings.py` | proof_level/proof_basis/quotes/counterevidence |
| fact provenance | `record_fact` / `flags.has_provenance` | 检查工具真输出，禁止 input echo 冒充观察 |
| retester | `qsight/core/retester.py` | 独立上下文、独立 session、原始证据只读 |
| adversarial gate | planner/worker prompts | 五轴反证 + 明确证据否决 |
| worker trace sharing | `activity`/`traffic_search`/`evidence_search` | 结构化 worker trace 检索与引用 |
| coverage frontier | `qsight/core/coverage.py` | frontier 而非全量；缺口驱动 |
| DSH tool design | worker tool schemas | 小工具面、skills 按需、bounded output |
| DSH subagents | `subagent_run`/roles | verifier/retester 独立上下文 |

---

# 4. 落地阶段

## P0：控制不变量（必须先做）

1. duplicate_intent：
   - only in-flight duplicate
   - finished 不永久封死
   - recent_done 规则：同方向重试必须有 new_evidence / 新 acceptance
2. hypothesis lifecycle：
   - close_reason 必填
   - closed 变体拦截
   - reopen 需 new_evidence + reopen_reason
3. proof gate：
   - 保留已落地的 positive/negative/oracle
   - 加 evidence quote 逐字校验
   - 加 proof_level / proof_basis
   - suspect/not_reproduced 降级 impact（已落）
4. fact provenance：
   - evidence 必须来自工具真实输出
   - 不能是模型输入、脚本 echo、自己写入内容
5. assessment 只产出 evidence/report，不生成 flag delivery（已落）

## P1：能力账本与对抗性验证

6. capability ledger：
   - held/required/closed
   - proving ids
   - intent consumes/gains
   - goal 依赖 capability 而不是工具名
7. adversarial gate：
   - reachability
   - preconditions
   - downstream controls
   - scope
   - simpler explanation
   - 反对意见必须有证据
8. isolated verifier/retester：
   - 独立上下文
   - 只读原始请求/响应
   - 不继承原 worker 结论

## P2：成本、覆盖、可观测

9. coverage frontier：
   - 只派未覆盖且高价值 frontier
   - 不再把所有历史都塞回 planner
10. trace search / evidence handles：
   - 有界输出
   - worker trace 可检索
   - 证据引用 id
11. metrics：
   - 每方向实验数/信息增益
   - 假阳性/漏检
   - verified 需 quote 命中率
   - 各 hypothesis 状态分布
   - 子代理复核一致率

---

# 5. 不做的事

- 不新增 `shiro_probe`、`ssti_probe`、`actuator_probe`、`presto_query` 等漏洞专用工具；
- 不做“看到 Shiro → 默认 key”的固定路由；
- 不复制 ARTEX Go/Postgres/Norma 代码；
- 不新增多个 planner；
- 不把知识卡硬编码进工具；
- 不把 `assessment` 的成功标准改成 flag；
- 不把提权/改状态简单当只读任务；
- 不取消 scope/policy/guard。

---

# 6. 验收标准

1. hfyz 类：
   - `#21354` 只测 query 时 done=false；
   - `#21505` Cookie 后续可执行，不被历史 dedup 跳过；
   - 即使 H1 失败，H2–H5 仍在；
   - 认证后 SSTI/RCE 有 follow-up。
2. hfsz 类：
   - 默认口令“请输入正确的验证码”不能 verified；
   - 必须正/负对照+oracle+quote；
   - suspect 后 impact 降级；
   - assessment 不生成 flag delivery。
3. 通用：
   - capability ledger 可以表示“已获得会话/可执行/可读对象”；
   - closed capability 不可被 target chain 随意消费；
   - 同方向重试必须有新 evidence；
   - 所有 finding 的 proof level 与 verify_state 一致。

---

## 结论

QSight 不需要变成 ARTEX，也不需要变成扫描器。

需要把 ARTEX 最新版的以下“不变量”迁到 QSight：

1. **只在途去重**
2. **假设有关闭/重开证据**
3. **能力账本**
4. **反事实 proof gate**
5. **独立 verifier/retester**

同时按 DSH 的方式保持：

- 工具少而通用
- 知识放 skills
- 输出有界
- 子代理隔离
- 目标持久化

这才是适合 QSight 的完整能力强化路线。
