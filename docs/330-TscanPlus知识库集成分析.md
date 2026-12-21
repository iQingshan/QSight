# docs/330 · TscanPlus knowledge.db 集成分析

分析对象：`C:\Users\123\.config\TscanPlus\config\knowledge\packs\knowledge.db`
大小：约 177 MB
只读检查，未修改该文件，也未写入 QSight。

## 1. 结论

**可以集成，而且技术上成本不高；但不建议把 9580 条记录原样导入 QSight 的 knowledge 表。**

推荐方式：

> **先做只读外部知识源 adapter，按需检索；只筛选通用方法论/playbook/模板做受控导入；不要把 7190 条目标专用 poc 和脚本直接当权威知识。**

原因：

- 数据结构完整、FTS5 已建好、内容量大；
- QSight 已有 `search_experience` / RAG / knowledge / skill “检索”入口；
- 但知识库内容大量是**特定目标的历史记录、payload、密钥/域名/目标指纹**；
- 直接导入会污染 QSight 的检索质量、增加 177MB DB/上下文成本、还有越界/泄密/误导风险。

## 2. 知识库现状

表：

```text
poc
poc_fts (FTS5: title,cve,component,versions,tags,description,content)
```

关键字段：

- `code`（slug）
- `title`
- `kind`：poc / script / template / exp / payload / methodology / markdown / playbook
- `category`
- `cve`
- `component`
- `versions`
- `severity`
- `language`
- `source` / `source_url`
- `description`
- `usage`
- `content`
- `path`（路径引用，但实际文本已存 DB content）
- `verified` / `verified_note`
- `hit_count` / `used_on`
- `engagement_id` / `engagement_name`
- `asset_target`
- `found_by_agent`
- `tags`
- `created_by` / `created_at` / `updated_at`

统计：

```text
总记录       9580
verified=1   9411
verified=0    169
source=self  8776
source=manual 739
source=web     52
```

kind 分布：

| kind | 数量 | 内容 |
|---|---:|---|
| poc | 7190 | 目标/漏洞专用 PoC，多为历史实测 |
| script | 904 | 目标专用脚本 |
| template | 424 | 模板 |
| exp | 346 | exploit |
| payload | 341 | payload |
| methodology | 336 | 方法论 |
| markdown | 29 | 笔记 |
| playbook | 4 | playbook |
| http/bash | 5 | 其它 |

有 `content` 的记录：7537。
有 `description/usage/content` 的记录：9570。
目录中只有 knowledge.db；`path` 指向的文件大多不在目录里，但正文已存在 `content`，**不需要依赖外部 path 文件**。

## 3. 这个知识库有什么价值

### 高价值内容

- methodology / playbook / markdown：
  - 实测方法论；
  - 阴性结论；
  - 路径/参数/认证/WAF 判断方法；
  - 失败经验（negative / decoy / WAF / 假路由）。
- `verified_note` 里有真实实验条件和判定 oracle；
- 对不同目标/组件的历史教训能帮助 QSight 避免重复探测。

样例：

- nginx 静态镜像路径穿越阴性判定方法；
- 12bet .NET action 级白名单/114 门槛矩阵；
- 开放重定向 + 双重 urldecode 链；
- mock/克隆源站诱饵判定；
- 弱口令面已证否（注意限速/锁定）。

这些和 QSight 当前需要的：

- 发现后的影响证明；
- 认证/会话/token 状态机；
- 业务逻辑/参数矩阵；
- negative evidence；
- 多入口关联

高度相关。

### 不适合直接信任的内容

- `poc/script/exp/payload` 主要是**特定目标、特定时间、特定环境**；
- `verified=1` 只是 TscanPlus 历史记录，不等于 QSight 当前任务的 verified；
- `source=self` 大量条目来自历史 agent 实验，不能当通用事实；
- 有记录包含真实目标域名/IP/路径/凭据/密钥片段；
- 有 `script/poc` 可执行 payload；
- 没有看到 license/使用权限说明（只有 db / packs.json / settings.json）；
- TscanPlus settings 中 `auto_add_findings=true`，绝不能照搬成 QSight 的自动 finding。

## 4. 推荐集成架构（适配 QSight）

### 4.1 采用只读 Adapter，不直接塞进 QSight knowledge 表

新增（规划）：

```text
qsight/rag/tscanplus.py
  - open readonly sqlite
  - search(query, kinds=None, limit=...)
  - get(code/id)
  - normalize
```

接入：

```text
tools.search_experience / _rag_search
  local QSight knowledge + external TscanPlus search
```

结果必须标注：

```json
{
  "source": "external:tscanplus",
  "kind": "methodology",
  "code": "...",
  "title": "...",
  "category": "...",
  "cve": "...",
  "component": "...",
  "verified": true,
  "external_verified": true,
  "trust": "external_reference",
  "requires_validation": true,
  "content_excerpt": "...",
  "source_url": "..."
}
```

优先顺序：

```text
本地任务 facts/findings/observed evidence
> 本地 QSight verified experience
> TscanPlus methodology/playbook
> TscanPlus 目标专用 poc
```

### 4.2 第一步只开放通用 knowledge

建议第一阶段只检索：

```text
methodology
playbook
markdown
note
```

必要时再加：

```text
template
exp
poc
```

但必须标注 `external_reference`，不能自动执行、不能直接转 fact、不能直接转 verified finding。

### 4.3 受控导入（可选，不导入全部）

只有以下条件同时满足才导入 QSight `knowledge` 表：

- kind in methodology/playbook/markdown/note，或人工审核过的 template；
- `verified=1`；
- 不含真实凭据/密钥/目标私密数据；
- 脱敏后通过 DLP/secret scan；
- 有可复用方法论价值；
- 未重复（hash/code dedupe）；
- 保留 `source` / `code` / `source_url` / `external_verified` / `requires_validation`；
- 明确 `not proof of current target`。

初版建议导入约 **300–600 条**高价值方法论/playbook/模板，不是 9580 条全量。

### 4.4 用途限制

- 只能作为“经验参考/待验证假设”；
- 不允许作为 `verified`、`fact observed`、`goal proof`；
- 不直接执行 `script/poc/exp`；
- 不照搬 TscanPlus 的 `auto_add_findings`；
- 不覆盖当前任务证据；
- 评测/闭卷模式下可关闭外部检索（QSight 已有 benchmark/闭卷知识限制逻辑）。

## 5. 必须增加的安全/质量过滤

1. **secret 扫描**
   - API keys、JWT、Cookie、Password、WireGuard/私钥、Authorization；
   - 样例中已看到包含真实高德 key、WireGuard 密钥等敏感内容；
   - 导入前必须脱敏或直接排除。

2. **目标专用内容隔离**
   - 域名/IP/asset_target 只作为历史案例，不进入当前任务 fact；
   - `engagement_id` / `asset_target` 不应作为通用知识传播；
   - 不同客户/任务之间不能泄漏。

3. **内容长度与上下文预算**
   - 单条 content 可能 thousands 字符；
   - 检索只返回摘要 + code/handle；
   - 需要时再展开；
   - 不能让 9580 条全部进入 prompt。

4. **版本/时间衰减**
   - `updated_at`、component/version、CVE 需要新鲜度；
   - 空 severity/空 CVE/特定 IP 的记录降权。

5. **重复/相似去重**
   - title/code/hash；
   - 大量同类目标经验要合并。

6. **FTS 中文**
   - SQLite FTS5 默认分词对中文整句不友好；
   - 参考 QSight RAG 当前实现：词面 + 向量；
   - 适配器应对 query 做 token/关键词提取，或用 LIKE + hash embedding；
   - 不能只依赖 raw `MATCH`。

## 6. 推荐实施阶段

### Phase 1（低风险，先做）

- 只读 adapter；
- feature flag `QS_TSCAN_KNOWLEDGE_PATH`；
- 只查 methodology/playbook/markdown/note；
- 返回 top 3–5 条摘要，带 source/trust/requires_validation；
- 不写入 QSight DB；
- 不自动执行；
- 加测试：只读打开、FTS/LIKE 检索、源路径不存在时 fail-safe、内容截断、secret redaction、闭卷模式禁用。

### Phase 2

- 合并到 `search_experience` 的 ranking；
- 本地 knowledge 优先，external 其次；
- 结果带 `@knowledge:tscan:<id>` handle；
- 前端/日志显示 external source。

### Phase 3

- 选择 300–600 条通用方法论/模板做受控导入；
- 脱敏 + dedupe + embedding；
- 保留 origin metadata；
- 定期更新/过期。

### Phase 4

- 用 TscanPlus 方法论做 A/B：
  - 看是否减少重复探针；
  - 是否提高 candidate→verified；
  - 是否减少无效路径/误报；
  - 不允许它直接参与“事实/证明”。

## 7. 最终判断

| 项目 | 判断 |
|---|---|
| 技术可集成 | **可以**，SQLite 只读接入简单 |
| 数据价值 | **中高**，methodology/playbook/negative knowledge 很有价值 |
| 直接全量导入 | **不建议** |
| 作为权威事实 | **不允许** |
| 作为检索参考 | **推荐** |
| 作为自动执行 payload 库 | **不建议** |
| 安全风险 | 中高：含目标专用资料与密钥/敏感内容 |
| 实施优先级 | **高**，可作为 QSight 的外部经验知识源 |

一句话：

> **可以集成，但应当作为“只读、外部、待验证的经验参考”集成，而不是把 9580 条历史 PoC 直接灌进 QSight 的 authoritative knowledge。**
