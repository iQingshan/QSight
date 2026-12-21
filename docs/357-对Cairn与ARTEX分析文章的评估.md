# docs/357 · 对《基于对 Cairn 和 ARTEX 的分析所产生的一些思考》的评估

文章：https://mp.weixin.qq.com/s/0AVOqclcynj4lXbEF3Y4wg
评估对象：Cairn / ARTEX 的探索机制与可改造方向。

## 1. 文章在讲什么

作者基于 Cairn / ARTEX 的共享图 Fact→Intent→Fact 循环，讨论了五类方向：

1. **行动选择**：A* / MCTS 等搜索算法参与 Intent 候选排序；
2. **状态表示**：用 POMDP 描述部分可观测、不确定环境；
3. **数据管理**：事件溯源 + CQRS，区分事件流/读模型/冲突消解；
4. **原语简化**：State–Intent 二原语；Fact–Goal–Step（FGS）图；
5. **信息建模**：内容、来源、时间、主体、目的、情境、关系；语义坐标、区域点亮、关联点亮、语境切片；把“观测”与“判断”分开。

文章的结论是探索性的，作者自己明确说：

> 这些想法还没有完整方案，也没有证明比现有方法更高效。

## 2. 对 QSight 最有价值的启发

### 2.1 它精准说中了 QSight 当前的根本问题

文章指出：

> 资产图不是完整世界状态，探索图不等于搜索策略；Fact–Intent 协议保留依赖，但不规定信念、信息价值、信息暴露。

这对应 QSight 过去的状态：

- 有 world_state / hypothesis / mainline / negative / shared_asset_graph；
- 但大多还是“观测记录 + 模块建议”，不是可计算的信念状态和搜索策略；
- 因此模块越加越多，规划仍靠 LLM 启发式。

这条判断比“再加一个图/加一个模块”更重要。

### 2.2 “被点亮/被关联”不等于已证实

文章明确区分：

- 原始观测；
- 由观测支持的判断；
- 尚未解决、可作为 Intent 依据的缺口；
- 关联点亮的信息只是“值得检查”，不代表已证实。

QSight 的对应问题：

- candidate / suspect 很多，verified / impact-proven 很少；
- observed cookie/token 被当成 credential 信号；
- 关联资产/共享图里的信息可能被 planner 当作既成事实；
- 旧版本/已失效的 session 可能污染当前判断。

**这是现阶段最值得落地的方向。**

### 2.3 信息要有适用性维度，不只是内容

文章建议记录：

```text
内容：观测/事实/判断
来源：哪个工具/哪个过程采集
时间：产生/有效/过期
主体：服务/主机/IP/租户/账号
目的：支持哪个目标/判断
情境：部署版本、环境、前提
关系：引用/因果/冲突/支持
```

这对 QSight：

- 现有 facts/world_state 偏“内容 + 主体 + 来源”，缺时间有效性、版本、适用情境、冲突关系；
- 导致 stale token/world 状态、旧发现污染当前推理；
- 需要把“观测”和“据此相信什么”分开存；
- 不是只加一个 `confidence` 字段，要记录“哪条观测支持哪条判断、在什么条件下成立”。

### 2.4 用“目标 − 状态”的缺口生成 Intent

文章引用：

```text
while (goal - state).facts:
    state = intent(state)
```

这与 QSight 的 goal/hypothesis/mainline 很契合。

当前 QSight 很多意图是：

```text
再试一个参数
再打一个端点
换 payload
```

更理想：

```text
目标要求：读取 flag/受保护数据
当前状态：缺少某权限/会话/对象 ID
缺口：需要 X
Intent：获取 X 的最小可验证动作
```

这比“多生候选”更通用。

### 2.5 行动选择要有成本/收益/信息价值

文章讨论的 A*/MCTS 对 QSight 的启发不是立刻引入算法，而是：

```text
行动价值 =
  成功概率
× 对目标的贡献
+ 信息增益
- 成本
- 风险/暴露
```

QSight 现在的 high-value follow-up、时间银行、preferred_tool 已经在往这个方向走；但还没有明确的：

- 每条行动的信息增益；
- 失败成本/时间成本；
- 证据缺口对目标的贡献；
- 不确定性（belief）更新规则。

### 2.6 事件审计

文章提到事件溯源/CQRS：

- 事件流可回放；
- 状态视图与审计视图分离；
- 冲突显式处理。

QSight 已有 activity/audit/exploration_nodes，但状态散落在 settings 与表中；对复盘/重放不够完整。

## 3. 不应该直接照搬的部分

### 3.1 不要马上上 A* / MCTS

原因：

- 没有可靠的 action cost/success probability；
- 没有世界模拟器/rollout 模型；
- 搜索节点、计划前缀、目标判定尚未统一；
- 当前真实问题还是工具/证据/调度，不是“候选排序不够最优”；
- 我们用这个方向做“概念升级”，很容易重演“加模块没提分”。

可替代做法：

```text
先用 best-first / 优先级队列：
候选 intent 按 证据增益 + 目标贡献 - 成本 排序
```
而不是 MCTS。

### 3.2 不要现在上 POMDP / POMCP

POMDP 建模成本高：

- 需要信念表示/更新；
- 需要奖励函数；
- 需要可观测模型；
- 真实目标噪声大。

现阶段用轻量 belief 即可：

```text
hypothesis.confidence
+ evidence_for
+ evidence_against
+ last_updated
+ stale/expired
```

### 3.3 不要重写为事件溯源/CQRS

当前已有：

- activity；
- audit；
- exploration_nodes；
- settings；
- world_state。

全量事件溯源会带来版本、幂等、并发、投影重建等复杂度；在调度/能力未稳之前不值得。

### 3.4 不要把“语义坐标/面状点亮”做成新的复杂 RAG

文章自己说这些还只是直觉；QSight 的瓶颈不是语义检索，而是：

- 证据有效性；
- oracle/提取；
- 工具采用；
- 调度与预算。

做向量/语义空间很可能会增加噪音，且无法解决 candidate→verified。

## 4. 对 QSight 的具体落地建议

### P0：证据适用性与冲突（直接可做）

给 facts/observations/evidence 增加通用元数据：

```json
{
  "source": "tool|agent|inference",
  "observed_at": "...",
  "valid_until": "...",
  "target": "...",
  "scope_ref": "...",
  "version/deployment": "...",
  "session_id": "...",
  "confidence": "observed|inferred|verified",
  "supports": ["claim_id"],
  "contradicts": ["claim_id"],
  "context": "..."
}
```

规则：

- observed != inferred；
- inferred != verified；
- candidate != impact；
- stale/expired 证据不得继续支撑当前判断；
- 冲突证据要保留，不要静默覆盖；
- 关联/共享资产只是“候选视野”，不是事实。

### P1：缺口驱动 Intent

把 `goal - state` 明确化：

```text
Goal：读取受保护数据
State：当前只有匿名权限
Gap：缺少有效会话 / 对象归属信息
Intent：先验证 auth → 再验证对象访问
```

每个 Intent 必须写：

- 要填补哪个 gap；
- 完成后哪些 fact 可更新；
- 失败后关闭哪个方向。

### P1：轻量信息价值排序

不用 A*/MCTS，先给候选计算：

```text
priority =
  evidence_gain
+ goal_contribution
- cost
- risk
```

并用真实数据校准，而不是只写 prompt。

### P2：对 event/audit 做投影

不用重写；先把关键状态变化统一写 append-only event：

```text
intent_created / claimed / completed
evidence_added / invalidated
claim_supported / contradicted
oracle_changed
```

再从事件投影 planner view / audit view。

### P3：以后再考虑搜索算法

顺序：

```text
状态/动作/成本明确
→ best-first 队列
→ 有真实 A/B
→ 再考虑 A* / MCTS
```

## 5. 结论

这篇文章对 QSight **有帮助，但帮助不在“马上引入 A*/MCTS/POMDP”**，而在三个判断：

1. **共享图/状态记录不等于搜索策略；**
2. **观测、推断、信念、验证要分开；**
3. **信息要有来源、时间、主体、情境、关系、适用性，不是堆 fact。**

对当前 QSight，最值得落地的是：

```text
证据适用性 + 冲突保留
+ 缺口驱动 Intent
+ 轻量信息价值排序
+ 明确区分 observed / inferred / verified / impact
```

而不是再引入一整套搜索/POMDP 框架。

文章是概念性思考，尚无可验证效果；应作为设计参考，不应作为立刻增加复杂度的理由。
