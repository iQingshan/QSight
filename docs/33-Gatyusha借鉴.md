# 33 · Gatyusha 借鉴：可修订的证据、独立复核、经验撤回

> 项目：[moyunseclab/Gatyusha](https://github.com/moyunseclab/Gatyusha) ——
> "面向复杂业务系统的安全托管验证体系"。原文见 `_artex_ref/Gatyusha_README.md`。
>
> 它抓住了一个我们没处理的问题：**执行所依赖的前提会变，早期判断会被推翻。**
> 我们的模型里事实一旦写入就是"永久为真"，漏洞一旦上报就是"已确认"。

---

## 1. 它的五个机制，与我们的差距

| Gatyusha | 做法 | QSight 原状 | 本轮 |
| --- | --- | --- | --- |
| 可修订的证据图与能力依赖 | 事实带有效性与版本；身份/角色/密钥/会话登记为"能力"，成为意图的**显式前提**；能力失效 → 依赖它的方向被阻止 | 事实无失效概念，写进去就是真 | ✅ 已补（stale/refuted + 依赖提示） |
| 独立复核与证据校准 | 复核必须用**不同于原发现**的意图；原始记录不能自证；结果分已验证/未复现/待补证 | `report_finding` 上报即确认 | ✅ 已补（verify_finding 硬约束） |
| 有来源与撤回机制的经验复用 | 经验关联来源任务与复核结果；来源证据失效 → 撤回，并向已使用方传递 | playbook 沉淀后永久有效 | ✅ 已补（retract + 召回过滤） |
| 多视角规划（业务逻辑 + 反向假设） | 常规探索之外，引入"角色/状态转换/业务不变量"分析与"先提可证伪条件"的反向假设 | 单一 planner，正向枚举 | ✅ 已补（planner 反向假设段） |
| 探索价值与执行成本联合反馈 | 评分含有效事实前提、能力解锁、预期信息量、复核状态、重复尝试、已耗时；**评分不唤醒规划** | 有投入产出计数，无评分/唤醒分离 | 部分（已有计数与死路清单） |

---

## 2. 本轮落地

### 2.1 事实可被推翻（stale / refuted）
* 复用节点 `state`：`refuted`（被推翻）/ `stale`（前提待重核），原始记录保留；
* `store.invalidate_fact(task_id, node_id, by_node, reason, hard)`；
* `store.facts_by_validity()` → `{active, stale, refuted}`；
* 工具 **`invalidate_fact`**：模型可以主动降级自己或别人的旧结论；
* worker 上下文：`## 已失效的结论（别当依据，需要就重新取证）`；
* planner 上下文：`## 已失效的结论（保留原始记录，但别再直接依赖）`。

典型场景（正是我们之前的浪费）：凭据过期后，基于"admin 可登录"的意图还在跑；
现在这条事实能被打成 `stale`，规划者会看到并重新取证。

### 2.2 独立复核（不能自证）
* `findings` 新增 `verify_state / verified_by / verify_note`；
* `store.verify_finding()` **硬约束**：复核意图必须不同于原始发现意图，否则
  `ValueError: 复核必须来自不同意图：原始发现意图不能给自己作证`；
* 工具 **`verify_finding`**：`verified / not_reproduced / suspect` + 新取得的证据；
* planner 上下文：`## 未复核的高危发现（自己上报不算确认）`，附"值得派不同手法去复验"；
* `store.unreviewed_findings(min_severity="high")` 供调度/报告使用。

### 2.3 经验可撤回
* `knowledge` 新增 `status / retract_reason`；
* `store.retract_knowledge(task_id=…, knowledge_id=…, reason=…)`；
* `rag.search` 与 `knowledge_vectors` 都按 `status='active'` 过滤 —— **撤回的卡片不再被召回**。

### 2.4 反向假设
planner 每轮多一段：
```
## 反向假设（可选但常有用）
- 如果当前最关键的判断是错的，最可能错在哪一步？用一条便宜的意图去证伪它，
  比继续在错的前提上加码更省。
```

---

## 3. 验证（`tests/test_gatyusha.py`，5 条）

```
✓ 事实可被标记 refuted 并按有效性分组
✓ 复核必须来自不同意图（自己作证被拒），不同意图可标记 verified 并记录 verified_by
✓ 未复核高危发现清单只包含 high/critical
✓ 撤回后的经验不再被召回（撤回前能召回）
✓ worker 工具集包含 invalidate_fact / verify_finding，且配置与目录对账为空
```

全量：**168 passed**。

---

## 4. 还没抄的部分（以及为什么）

| Gatyusha | 为什么不抄 |
| --- | --- |
| 业务建模（角色/租户/不变量的独立建模作业） | 需要业务领域输入，评测里没有；等有真实客户环境再上 |
| 能力依赖的**图传播**（前提失效自动阻断下游意图） | 我们已用"提示 + 死路清单"覆盖 80% 收益；做成图传播需要意图级前提声明，改动过大 |
| 多规划器并行（常规/业务/反向三类规划器共享队列） | 单 planner + 反向假设段已拿到主要收益；多规划器先把调度复杂度拉满 |
| 评分触发与业务进展分离（评分不唤醒规划） | 我们本来就没有"评分唤醒"，天然满足 |
| 目标语言 8 种 / 设备上下文（Windows/Android） | 与评测目标无关 |
