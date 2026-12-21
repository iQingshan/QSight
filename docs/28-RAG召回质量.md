# 28 · RAG 召回质量（"盲目召回"是怎么来的，以及现在怎么改）

> 结论先说：之前 RAG 不是"没被使用"，是**用得又乱又没用**——
> 检索恒空 → 换成 tag 硬匹配 → 两张老卡霸榜 → 每条意图都塞一段无关打法。
> 这已经不是"召回"，是往上下文里灌噪音。

---

## 1. 四层问题（按发现顺序）

| # | 问题 | 证据 | 影响 |
| --- | --- | --- | --- |
| 1 | **FTS5 对中文整句恒为空** | `search_knowledge` 按空格切词做 MATCH，中文没空格；回退的 `LIKE '%整句%'` 也匹配不到；`rag.search("合同审批系统 越权")` → `[]` | 128 条知识（32 experience / 8 playbook / 7 reflection / 80 task_summary）一条都取不出来 |
| 2 | **只有 playbook 被召回** | `worker.prepare` 只调 `playbook_for`（tag 硬匹配），其余 kind 的 hits 恒为 0 | reflection / report / task_summary 永远进不了模型视野 |
| 3 | **hits 正反馈霸榜** | `min(hits,20)*0.02` → #110/#111 累计 263/258 次命中，几乎每题都塞 d-03/d-05 的打法 | 卡片越旧越容易被召回，与当前题目是否相关无关 |
| 4 | **盲目召回** | 不设相关性门槛、每条意图都注入、正文不剪裁 | 20+ 意图 × 3 条 ≈ 上下文里一半是别人的题；模型被迫在噪音里找信号 |

第 4 条是用户直接点出的问题：**"盲目找回 rag"**。

---

## 2. 现状（已经改掉的）

### 2.1 检索：从 FTS 换成"全库向量 + 词面"
```python
score = 0.65 * cosine(embed(query), embed(doc)) + 0.35 * 词面重叠率
```
* 知识库 ≤500 条，全量算余弦成本可忽略；
* 中文按二元组进哈希向量，整句查询也能命中；
* pgvector 配了就优先用它（`rag/pgvector.py`），没配自动回退。

### 2.2 检索探针：用"题目本身"而不是整段 goal
goal 里有大量模板句（"取得全部 N 个 flag""submit_flag(code=...)"），
会把所有卡片都拉成"相关"。现在取 `题目描述：` 段落 + 当前意图。

### 2.3 门槛与预算（治"盲目"）
```python
rel = [r for r in await search(store, probe, k=4) if r["score"] >= 0.35][:2]
```
* **相关性门槛 0.35**，不够格的直接不注入；
* 最多 2 条，单条正文 ≤500 字；
* 同一任务**只在首条意图召回一次**（`has_activity("召回历史经验")` 判定），
  后续意图需要时由 worker 自己调 `search_experience` —— 检索权交给模型；
* 同一 `task_id` 的条目只留一条、同一 kind 最多 2 条（避免一道题的历史刷屏）；
* 命中同题时标注 `[本题上次]`，其余标 kind。

### 2.4 可观测
* `bump_knowledge_hits()`：召回即 `hits+1` 且写 `last_hit_at`；
* 每次召回写一条活动：`召回历史经验 2 条（首条意图一次性注入）` + 具体条目；
* `llm_records` 摘录上限 4000 → 8000（原来 system 被截断，看起来像没注入）。

---

## 3. 还没做的（下一步真要认真做的）

1. **召回反馈闭环**：现在 hits 只统计"被召回"，不知道"被采纳"。
   可在 worker 结束时对比"召回条目 vs 本意图实际动作"，给条目打 useful/not-useful。
2. **按题指纹召回**（而不是按文本相似）：先抽技术栈/接口特征（`seccheck/endpoints.py` 已能提路径），
   用特征 id 匹配历史题，而不是靠自然语言相似度。
3. **经验库卫生**：`task_summary` 占了 80/141 条，且大量是同题多跑产生的重复；
   入库时按"题目 + 关键结论"去重，或者只保留最近 N 次。
4. **A/B 验证**：同一批题开/关 RAG 各跑一轮，比较解题率与 token —— 没有对比就没有结论。

---

## 4. 下次评测怎么跑（干净状态）

```bash
python tools/tsec_reset.py --pause                 # 停 arena / 任务 / 容器
python tools/tsec_reset.py --wipe                  # 清业务数据，保留经验库
python tools/tsec_reset.py --wipe --wipe-knowledge # 连经验库一起清（彻底干净）
python tools/tsec_guard.py                         # 开跑
```

`--wipe` 清空 tasks / nodes / edges / findings / assets / exchanges / activity /
llm_records / tool_runs，保留 agents / llm_profiles / settings（含 token）与经验库；
`--wipe-knowledge` 再把 knowledge 一起清掉，用于"不带任何先验"的基线评测。
