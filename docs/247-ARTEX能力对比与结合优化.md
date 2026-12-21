# docs/247 · ARTEX 的强点与 QSight 结合优化方案

> 依据：用户截图（ARTEX / GingerPentestAI 任务"德莎2 #26"，目标"只测试当前给出的url; 发现存在的所有漏洞; 禁止调用删除接口"，
> 确认发现 **123**：严重 7 / 高危 41 / 中危 47 / 低危 28）；本地上游源码 `C:\Users\123\Desktop\project\QSight\_artex_ref`
> （prompts 已拷贝在 `qsight/prompts/artex/`）；我们 6h 评测数据（docs/245、246）。
> 只做分析，未改代码/数据。

---

## 0. 先看清截图里 ARTEX 到底强在哪

1. **广度**：一个任务 123 条确认发现，低危 28 条也保留（不是只报高危、不是只找 flag）。
2. **类别非常集中且系统**：可见 #196–#204 大量是 **"功能级授权缺失"**，按控制器/端点族逐条：
   JeecgDemoController、Shop 写端点、online cgform 设计/按钮配置、在线表单 enhance.js、
   自定义监控端点、多个只读管理端点……每条都带 **CWE**（CWE-89/…）、资产（smartlink.tesa.cn）、
   发现时间、状态（待处理）。
3. **链式深度**：不是单点，而是链——
   - 内网 Redis 可读 → 333 个有效用户 JWT 会话（含 222 个 admin，已实证可接管）；
   - LiteLLM master key 只读管理面越权（与低权 key 对照）→ 全量 SpendLogs / Key 元数据；
   - LiteLLM `/mcp-rest/test/connection` 后果实证 → 导出 `LITELLM_MANIFEST_KEY` 与数据库；
   - 容器内可达 Nacos / Redis → 内网 Redis 口令 → 内网横向。
4. **"未登记"意识**：有 finding 专门写"未登记 `/spp/model-mgmt/billing/debug`、`billing/topkeys`、
   `/spp/api/v1/smartlink/files/blob-key`"——他们把从 JS/流量里发现但资产表里没有的入口当作成果点。
5. **身份对照**："低价销售 key 对照" 说明他们拿低权身份当 baseline，去比高权/管理面的响应。

对应到上游源码，这些不是模型偶然发挥，而是**机制**：

| ARTEX 机制 | 源码/提示词 | 作用 |
|---|---|---|
| 独立渗透 agent（单 agent 从侦察到验证） | `prompts/artex/catalog__pentestDefaultTmpl.md` | "先广后聚、别隧道视野"；2–3 条不同机理路线并行；**一条路走透再下结论**；**对抗式自检**；"发现新资产→insert_assets、确认漏洞→report_finding" |
| Reporter agent | `catalog__ReporterDefaultPrompt.md` | report_finding 一落库就自动唤起；读证据、worker trace、绑定流量；输出结构化 Markdown（证据/复现/PoC/根因/修复）；browser MCP 截图 |
| Retester agent | `retester__RetesterDefaultPrompt.md` | 独立会话，最小复现，verdict = reproduced / fixed / inconclusive；证据落库 |
| 流量证据绑定 | `finding_workflow.go` | `traffic_refs` + role（baseline/proof/verification/supporting）+ `evidence_version`，报告与流量可追溯 |
| finding cases 去重/归并 | `finding_cases.go` | 按**同一实际缺陷/根因**合并（不是按标题/类型/token），保留原报告 + 统一报告 |
| finding 独立编号 | `findingIDGuidance` | finding_id 与探索 node_id 分离，证据工具用对 ID |
| worker 提示词 | `worker__workerDefaultTmpl.md` | "信号→手段"速查表；"写不存在/不可利用结论要有 ≥3 个不同维度的证据"；"交付优先" |
| 资产梳理 | `catalog__assetMapperDefaultTmpl.md` | 资产分 internet/boundary/internal 三层，解释入站路径 |

---

## 1. QSight 现状（用我们自己的数据说话）

### 1.1 6h 评测（37 题）
- 37 题，**finding 一共 37 条**（未解出 22 条），verified 仅 **11**（7 high + 2 medium + 2 info），
  high candidate 12、critical candidate 3、medium candidate 7，low 3、info 3；
- retest 87 次：reproduced 23、**unknown 59（68%）**、not_reproduced 5；
- 候选 flag 25 个：correct 11 + synced 1、**rejected 10**、pending 3；
- 并发：每题平均 LLM 并发 solved 3.4 / unsolved 2.0（worker_count=10）；plan fanout 1.7 条/轮；
- 意图 blocked 未解出 25.5%（主因"同族已派/已封闭"）；守卫拦 http 767 + bash 647；
- token：未解出中位 5.2M/题、总 1.73 亿（87%），只有 1 条 high 密钥泄露就曾被证明成"拿到权限"。

### 1.2 早前德莎（visitor/smartlink）
- 12 分钟 / 6.5 分钟两轮都只有 **1 条 high**（getEncryptedString 密钥泄露）；
- 登录链走不通：credentials 0（后来 1）；`/jeecg/api/tesa/...` 靠前缀探测才在最后一轮刚摸到；
- 前端 chunk 枚举、覆盖台账、参数矩阵等机制刚补齐（docs/224–228），还没在德莎上跑出 ARTEX 那种宽度。

### 1.3 已经具备但**没被自动用起来**的东西
- 工具：84 个本地工具，已有 `probe_matrix / probe_variants / harvest_frontend / discover_endpoints /
  sqlmap_scan / graphql_introspect / sqlmap / tcp_probe / jwt_tool / flag_hunt`…
- 提示词：ARTEX worker 的"信号→手段"表和"≥3 维度结论门槛"没有搬；我们的 worker 更偏"拿到目标物/flag"。
- finding 生命周期部件其实都在：`graphs/retester.py`（LLM 复测图）、`graphs/finding_merge.py`（归并判定）、
  `reports/generator.py`（任务报告）、`api/routes/cases.py`（finding cases）——但：
  * 复测图只有手动 `POST /api/findings/{id}/retests` 才跑，自动的只有机械 retester（unknown 68%）；
  * 报告是模板拼接（`generate-report` 直接拼字符串），没有 ARTEX 那种 reporter agent 自动撰写；
  * finding cases/归并也是手动 API，不是每条 finding 自动去重；
  * `report_finding` 仍是 worker"自愿调用"，没有"每条可复现利用都必须落 finding"的硬约束。
- 任务目标：`web_assessment` 模板写了"每类都测、每条结论带证据"，但**执行时的 goal 锚定**还是
  "取证 → 拿权限/flag → 报告"；`goals_proven / goal_achieved` 一到就停。ARTEX 那个任务是
  "发现存在的所有漏洞"，**目标是宽度**，我们的目标仍是**深度 + 交付物**。

---

## 2. 差距归因：不是"模型差"，是四件事没做

### 2.1 目标任务形态不同（最大原因）
ARTEX 这条任务的目标是 **"发现存在的所有漏洞"**；我们的任务要么是"拿 flag"、要么是"拿权限"，
机制上还把"目标有证据就收口"做成了硬规则（docs/227/231）。ARTEX 的宽度来自"目标是找全"，
我们的收口来自"目标已证明"。**这不是能力差距，是模式缺失**。

### 2.2 授权矩阵没有被自动铺开
123 条里占比最大的是"功能级授权缺失"。ARTEX 是拿一个低权身份（"低价销售 key"）逐个端点、
逐个 controller 对照（匿名 / 低权 / 管理），每个不一致就成一条 finding（连 CWE 一起给）。
我们的 `probe_matrix`/`contrast_targets`/`login_playbook`/覆盖矩阵都有，但：
- 自动化没接上（dispatch 侧 mostly 0 次）；
- 没有"默认要对全部已知端点 × 全部可用身份跑一遍"的强制覆盖；
- 低危/只读类越权在我们的判据里不被当作值得上报的 finding（"拿到目标物/flag"才是重点）。

### 2.3 finding 的"后半程"是断的
ARTEX：report_finding → Reporter 写结构化报告 → Retester 独立复测 → 流量绑定 → 归并/case → 交付。
我们：report_finding → 机械 retester（unknown 68%）→ 停止；`verified` 稀缺，
12 条 high candidate 没人复核（或复核失败），报告与流量/复现脱节。
→ 结果是：他们"确认发现 123"，我们"verified 11 / 37"，而且很多发现停在 candidate 不进入结论。

### 2.4 广度执行纪律与身份/凭据链
- ARTEX worker 提示词自带"信号→手段"表与"≥3 维度才可判死"；planner 规则允许"最多 4 条高价值方向"
  + 独立 agent 有"先广后聚"；我们的守卫 25.5% 拦截 + "同族已派/已封闭"让广度受限；
- ARTEX 会把凭据/JWT/Redis 口令当链路继续打（Redis→JWT 会话→admin）；
  我们的 credential/session 机制有，但"拿到 key/token 后自动去用"仍弱（6h 里 credentials 9、
  登录路走不通就断）。且我们任务创建接口 **不支持初始凭据/低权身份输入**——
  ARTEX 的"低价销售 key 对照"很可能就是用户提供的低权凭据；没有它，授权矩阵根本无从对照。

---

## 3. 结合优化方案（通用，不针对 JeecgBoot；分三批）

### P0-1　任务形态：加"findall"评估模式（ARTEX 式宽度目标）
- 新任务模板/模式（复用现有引擎，不是新系统）：目标 = **"覆盖并确认目标范围内所有可复现漏洞
  （高/中/低都算），按根因归类并给出证据"**；完成判据不是 flag/拿权，而是
  **入口覆盖 + 六类检查面都跑过 + 每条发现都有 finding**。
- 在 goal 分解与收口处**禁止提前 goals_proven**：至少等覆盖率/类别覆盖达阈值；
  `report_finding` 记录 low/medium 也计入目标证据。
- 可选加"独立渗透 agent"（单 agent 从头到尾，ARTEX `catalog__pentestDefaultTmpl` 的中文提示词几乎可直接用）
  作为 `pentest` 模式；QSight 已有 `pentest` agent 种子，缺运行图。两种模式都行；先做 findall 模板，
  再做独立 agent 评估。
- 验收：同一目标、同一时长下，对比"确认发现数（按等级分布）"与"每发现 token"。

### P0-2　授权矩阵自动铺开（最可能大量产出）
- 触发：出现第 2 个身份/权限位时（匿名 + 任一登录/低权凭据/高权凭据），自动把**全部已知端点
  （含 JS/流量里抽出的未登记端点）× 方法 × 身份**排成矩阵意图，分批探（`probe_matrix`），
  逐组输出"低权 200 / 管理 403"的差异；
- 判定：**同一端点族/控制器**若低权能读/写敏感数据 → 按族报一条 finding（带 CWE-862/285/639、
  等级按"只读/写/数据范围"分级），同根因自动归并；写操作单独提高等级。
- 前置：任务创建接口支持 `credentials/identities`（低权 cookie/key/账号）或从已发现会话/JS/配置里自动提取；
  在 UI/任务参数里显式提供"对照身份"。
- 这不绑定任何框架：矩阵 = 端点 × 身份 × 方法，任何站点/API 通用。
- 验收：授权矩阵覆盖率（有对照身份的端点比例）、"功能级授权缺失"类 finding 数量、
  低权对照下的 401→200 差异命中率。

### P0-3　补齐 finding 后半程（让"确认发现"成为真口径）
- 自动流水线：每条 `report_finding` → ① 绑流量（role/notes/evidence_version，沿用现有 traffic_refs）
  → ② **LLM Retester 图自动跑**（reproduced/fixed/inconclusive；我们已有 `graphs/retester.py`，
  改为自动 enqueue + 提示"最小复现/独立会话"，取代 68% unknown 的机械判）；
  → ③ **Reporter 自动写报告**（根因/影响/复现步骤/证据/流量引用/PoC/修复建议/CWE；把现有
  `generate-report` 从模板拼字符串升级为 agent 撰写，复用 `reports/generator.py`）；
  → ④ 同根因自动归并/去重（把 `graphs/finding_merge.py` + cases 从手动变自动）；
- `findings` 补 CWE/类别与资产绑定；`verified` 判定与报告相互独立（复测改状态，报告不改状态）。
- 验收：verified 率（6h 基线 30% → 60%+）、unknown 复测（68% → <30%）、
  报告完成率（finding 有结构报告的百分比）、重复 finding 合并率。

### P0-4　凭据/会话链（ARTEX 的"深")
- 凭据/密钥/会话成为一等资产：`record_credential` 后自动派"用它去读什么"（已有方向，需提高自动度）：
  Redis/DB/配置/云 API/JWT 兑换/会话收割；支持读取配置中泄露的 Redis 密码等；
- 从"源码 zip/前端/响应"里自动抽凭据与内部地址（ARTEX 的 #203/#208 都是这一步）；
- 内网可达性：把内部地址纳入资产图（internet/boundary/internal 三层），
  在授权范围允许时（或经 SSRF/隧道）继续；**范围外必须显式授权**（不能越界，但要有"申请扩 scope"的路径）。
- 验收：拿到凭据后的二次利用成功率、凭据→新资产转化数、内部链路的 finding 数。

### P0-5　提示词与执行纪律（把 ARTEX 的"人味"搬过来）
- worker 提示词补：`信号 → 手段` 速查表（报错栈/403/JS/JWT/上传/截断输出/未知端口…）、
  "判死需 ≥3 维度证据"、"发现即写回 + 交付优先"（我们已有"最后一公里"，但不是表格式速查）；
- 单 agent / findall prompt 要写"先广后聚、两三条机理不同的路线并行、一条路走透、对抗式自检"；
- 守卫调整：`同族已派` 只在"同端点+同维度"时拦；不同维度/不同端点应放行；
  负方向记忆按**根因**而不是 115 次同文案堆积（当前 evidence 表明记忆存在但 planner 仍重提）。
- 验收：blocked 意图占比（25.5% → <10%）；每轮新方向多样性；重复确认类活动下降。

### P0-6　浏览器/截图与前端覆盖（证据与面）
- 加 browser/Playwright MCP（ARTEX 用于真实渲染页面 + 报告截图；我们的 `browse` 只是 HTTP 取文本）；
- 入口清单：`harvest_frontend` + `discover_endpoints` 自动跑在每个 host 上（docs/226 已做，需确认采用率）；
  "未登记端点"作为 finding/资产——从 JS/流量里来的入口一律入库。
- 验收：端点清单覆盖（已知 JS 路由被登记比例）、报告截图/证据完整度。

### P1　UI/观测（对照 ARTEX 的"发现"页）
- 发现列表按严重级/状态/资产/流量绑定筛选；显示"确认/待复测/已修复"；
  手动按钮：复测、补报告、合并 case；状态列（待处理/已处理）——我们的 FindingList 目前只有基础展示。

---

## 4. 建议落地顺序（ROI 排序）

1. **P0-3 finding 后半程**（retester 自动 + reporter 自动 + 归并）——
   现有零件都在，只是没接上；直接决定"确认发现"的数量与可信度。
2. **P0-2 授权矩阵**——比"多试几轮"更能批量产生有意义的 finding；需要先加"初始身份/凭据"输入。
3. **P0-1 findall 模式/独立 pentest agent**——改变目标形态，避免"拿到权限/flag 就停"。
4. **P0-4 凭据链 / P0-5 提示词纪律 / P0-6 浏览器**——让上面的链条更深更稳。
5. **P1 UI**——把能力展示出来。

---

## 5. 横向验收（针对"能力"而非某道题）

| 指标 | 6h 基线 | 目标 |
|---|---|---|
| 同一目标确认发现数（按等级/类别） | 37 篇 finding / 37 题；verified 11 | 单目标高/中/低 finding 数上升；verified 率 60%+ |
| 授权矩阵覆盖 | 少量 probe_matrix；对照身份常缺 | ≥80% 已知端点 × 可用身份跑过 |
| finding 报告完成率 | 模板字符串为主 | 每条 verified finding 有结构化报告 |
| 复测 | unknown 68% | unknown <30% |
| 凭据→链利用 | credentials 9，闭环少 | 每条凭据都有"使用/收割"动作并记 finding |
| LLM 并发 | 2.0/题（worker 10） | ≥6/题 |

> 说明：ARTEX 截图的任务目标是"发现所有漏洞"、目标规模/时长/输入（低权 key）与我们的 6h flag 题不同，
> 123 vs 37 不是同口径；但"功能级授权缺失批量、Redis→JWT→admin 链、Reporter/Retester/case 流水线"
> 这些结构性差距是明确的，对照 docs/245 的数据可以定位。

---

## 6. 来源

- 截图：ARTEX（GingerPentestAI）任务"德莎2 #26"发现页（用户提供）
- 本地源码：`C:\Users\123\Desktop\project\QSight\_artex_ref`（agent / prompts）
- 我们：`docs/245-6h复盘-为什么解不出与慢.md`、`docs/246-6h复盘方案落地.md`、`data/qsight.db`
