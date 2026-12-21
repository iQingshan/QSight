# 26 · 复盘闭环 RAG（打法沉淀 → 召回 → 命中反馈）

> 目标：让每次跑完的任务**变成下一次的先验**，而不是跑完就扔。
> 这一章只讲一条闭环，别的一切（事件循环、压缩、轨迹回放）都排在它后面。

---

## 1. 为什么要这条闭环

上游 ARTEX 能"越跑越顺"，靠的不是更长的 prompt，而是**经验留在了库里**：

* 目标指纹（Next.js / Dify / HugeGraph / telnet…）→ 决定先打什么；
* 有效动作（哪个头绕过中间件、哪个路径拿到后台）→ 直接复用；
* 陷阱（猜了 12 次 `/api/*.php` 全 404）→ 明确别再干。

我们原先的反思（`insights/reflect.py`）只产出**自由文本经验**，
召回靠 `rag.search()` 全文匹配——同类目标能不能命中，全靠字面重合。
复盘闭环把这件事做成**结构化卡片 + 特征召回 + 命中计数**。

---

## 2. 闭环五段

```
任务结束
   │
   ├─(1) distill(store, task_id)          规则提炼，不编造
   │        findings / facts / intent_yields / tool_usage
   │        → 卡片(kind=playbook, tags=[tech…, vuln…])
   │
   ├─(2) 去重入库  is_duplicate(title, body)  → 已有则跳过
   │
   ├─(3) playbook_for(goal, scope)        下一次同类任务 prepare 时召回
   │        tag 重叠×2 + 正文命中 + hits×0.02 排序
   │
   ├─(4) worker prompt 注入 "## 同类目标的历史打法"
   │
   └─(5) hits += 1 → 用得多的卡片自然上浮（RL 味道最淡、最稳的加权）
```

对应代码：

| 段 | 位置 |
| --- | --- |
| 提炼 | `rag/playbook.py:distill` |
| 去重 | `rag/__init__.py:is_duplicate` |
| 召回 | `rag/playbook.py:playbook_for` |
| 注入 | `graphs/worker.py:prepare` → 模板变量 `playbook` |
| 计数 | `playbook_for` 内 `UPDATE knowledge SET hits=hits+1` |
| 触发 | `bench/arena.py:_learn`（任务终结时） |
| 接口 | `POST /api/knowledge/distill`、`GET /api/knowledge/playbooks` |

---

## 3. 卡片长什么样

```markdown
## 目标特征
tech: next.js, nginx　vuln: sqli, authbypass

## 目标
对 10.0.0.5 上的 Next.js 站点做注入与越权测试

## 有效动作
- [high] SQL 注入｜URL=http://10.0.0.5/item?id=1' 返回 SQL 报错
- 方向「先扒 /_next/static 下的 JS 找隐藏接口」产出 事实 4 / 漏洞 1

## 陷阱（别再做）
- 2 条意图跑完 0 产出（盲猜 /api/v1/export；扫 /admin.php）
- `http_request` 成功率仅 2/11，换个手法或换工具

## 统计
状态 completed｜事实 9｜漏洞 1｜轮次 4｜工具 http_request, sqlmap_scan
```

要点：

* **只写真实发生过的**。全部字段来自库里的 `findings/facts/intent_yields/tool_usage`，
  规则拼装，模型不参与，所以不会编故事。
* **tags 是召回键**。`TECH_PATTERNS` / `VULN_PATTERNS` 两张表命中即打标，
  技术栈与漏洞类各一路，召回时只看 tag 重叠就够用。
* **陷阱来自"零产出"反推**。`intent_yields` 是白名单（有产出的意图），
  取 `intents − intent_yields` 里 `state=done` 的就是白跑的方向。

---

## 4. 低信号任务不沉淀

```python
if not findings and len(facts) < 3:
    return None
```

理由：卡片库一旦被"什么都没挖到"的任务灌满，召回就退化成噪声。
宁可少沉淀，也不要污染先验。

---

## 5. 召回打分

```python
score = len(goal_tags & card_tags) * 2          # 特征重叠最重要
      + (1.0 if 任一 tag 出现在卡片正文 else 0)   # 宽松兜底
      + min(hits, 20) * 0.02                    # 命中加权，封顶 20 次
```

`score > 0` 才召回，取前 k（默认 3）。命中即 `hits += 1`，用于下轮排序。
封顶的意义：不让一条老卡片因为跑得多而永久霸榜。

---

## 6. 注入点与预算

`worker.prepare` 里：

```python
pb = await playbook_for(store, goal=task_goal, scope=scope, k=3)
vars["playbook"] = render(pb)      # 空列表 → 空串，模板整段不渲染
```

模板侧（`prompts/templates/worker.j2`）：

```jinja
{% if playbook %}
{{ playbook }}
{% endif %}
```

* 只进 worker，不进 planner——planner 要的是"往哪打"，历史打法是"怎么打"。
* 上限 3 张 × 单卡 1200 字，约 1–2k token，随任务规模摊薄。
* 卡片是**建议**不是命令：prompt 里明确写"先复用，不适用就按当前证据走"。

---

## 7. pgvector 语义检索（可选）

业务数据仍在 SQLite，向量单独放 Postgres：

* `QS_PGVECTOR_DSN` 未配置或没装 `asyncpg` → `enabled()=False`，
  `rag.search()` **自动回退** FTS5 + 256 维哈希向量，离线照跑；
* 写入 best-effort：SQLite 落库成功即成功，向量失败只 warning，`/api/knowledge/reindex` 可补齐；
* 建表语句见 `rag/pgvector.py:SCHEMA`（`vector(256)` + HNSW cosine）。

```bash
# 配置后一次性重建
curl -X POST http://127.0.0.1:8787/api/knowledge/reindex
# → {"ok": true, "total": 128, "indexed": 128}
# 未启用时
# → {"ok": false, "reason": "pgvector disabled", "total": 0, "indexed": 0}
```

---

## 8. 运维接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/knowledge/playbooks?limit=50` | 已沉淀打法，按 `hits` 降序 |
| POST | `/api/knowledge/distill?task_id=T&force=false` | 手动提炼（未完成需 `force=true`） |
| POST | `/api/knowledge/reindex` | pgvector 全量重建 |
| GET | `/api/knowledge/search?q=...` | 混合检索（pgvector 优先，回退 FTS5） |

---

## 9. 验证

```bash
python -m pytest tests/test_playbook.py -q      # 6 passed
python -m pytest -q                             # 144 passed
```

覆盖：打标正确 / 低信号跳过 / 去重 / 召回命中并计数 / 列表按 hits 排序 / 无 DSN 时禁用。

跑完一个真实任务后自检：

```sql
SELECT id, title, tags, hits FROM knowledge WHERE kind='playbook' ORDER BY id DESC LIMIT 5;
```

新任务开跑后，worker 的首轮 prompt 里应出现 `## 同类目标的历史打法（经验沉淀，先复用）`。

---

## 10. 已知边界

* 卡片是**规则拼装**，表达力弱于模型总结；后续可在 `distill` 末尾加一次
  便宜的模型润色（失败则退回规则版），但**不能**让模型新增未发生的事实。
* 召回是 tag 主导，跨技术栈的"通用手法"（如先看 `robots.txt`）目前不沉淀——
  这类内容更适合放 `skills/`，别混进 playbook。
* `hits` 只涨不跌，暂无"召回了但没用"的负反馈；需要时再加 `useful` 标记。
