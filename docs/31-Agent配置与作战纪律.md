# 31 · Agent 配置与作战纪律（ARTEX × sapper-v2 集成）

> 这轮不是改架构，而是把两个参照系的**配置层经验**落到 QSight：
> 角色怎么配、工具怎么挂、模型怎么分档、节奏怎么定。

---

## 1. 先说一个真事故：工具做了却没人能用

`sapper-v2` 的 doctrine 里有一句"检查 board 再行动"，等价到我们这里是**配置与工具目录对账**。

现状检查发现：

```
被 agent 配置挡掉的工具:
['discover_endpoints', 'list_credentials', 'record_credential',
 'traffic_search', 'traffic_get']
worker 实际可用 22 / 应可用 27
```

也就是说：**接口发现、凭据池、流量检索都实现了，但 worker 的白名单里没有**，
模型永远看不到 —— 功能等于没做。这解释了体检里 `discover_endpoints` 只有 2 次调用。

修复：
* `core/agents.py: T_WORKER` 补齐 5 个工具（现 27 个，与目录完全一致）；
* 新增 `agents.audit_tools(available, key)`：双向对账
  （`missing_in_catalog` 配置了但不存在 / `blocked_by_config` 存在但被挡）；
* `tools/tsec_preflight.py` 增加「Agent 工具对账」一项，开跑前必查。

---

## 2. 角色配置（12 角色，各管一段）

| 角色 | 工具数 | max_steps | 温度 | 定位 | 建议模型档 |
| --- | --- | --- | --- | --- | --- |
| planner | 17 | 6 | 0.2 | 只读图 + 派单，不打目标 | **强**（决策质量直接决定上限） |
| worker | 27 | 20 | 0.3 | 唯一动手的角色 | **便宜/快**（量最大） |
| goals | 0 | 4 | 0.2 | 目标分解 | 便宜 |
| reporter | 3 | 8 | 0.3 | 写报告/复盘 | 强（文字与因果） |
| judge | 2 | 4 | 0.0 | 审批/去重裁决 | 便宜（低温） |
| researcher | 1 | 4 | 0.1 | 检索经验 | 便宜 |
| retester | 5 | 12 | 0.2 | 复现验证 | 中 |
| chat / mainagent / auto | 9–10 | 10–12 | 0.3–0.4 | 与人交互、操作平台 | 中 |
| pentest | 30 | 30 | 0.3 | 单 agent 全流程（不用双图时） | 强 |
| asset_mapper | 3 | 8 | 0.2 | 资产归属梳理（只读） | 便宜 |

**模型分档（sapper 的 economy，我们已有基础设施）**：
```bash
QS_LLM_MODEL=deepseek-chat            # 兜底
QS_PLANNER_LLM_MODEL=<强模型>          # planner / reporter / judge 走这里
QS_WORKER_LLM_MODEL=<便宜快模型>        # worker / researcher / retester 走这里
```
也可以用 `llm_profiles` 表按角色单独配（`agents.llm_profile`）。

> sapper 的结论是"精英大脑决策、廉价大脑量产"，1B tokens 打赢 4.5B。
> 我们的 token 分布正好相反：worker 占 93%（2.77 亿 / 2.98 亿）——
> **把 worker 换成便宜档，是单项收益最大的一步**。

---

## 3. 技能包体系（知识不写死在代码里）

现有 8 个技能包，worker 按需 `load_skill`：

| 技能包 | 内容 | 来源 |
| --- | --- | --- |
| `web-exploit-patterns` | 按漏洞模式组织的手法（不依赖 CVE） | ARTEX |
| `api-recon` | 接口侦察方法论 | ARTEX |
| `tech-stack-playbooks` | 按技术栈的打法（Next.js/Dify/HugeGraph…） | 从代码里搬出来 |
| **`sapper-doctrine`** | **作战纪律：easy-first、按耗时升级、情报横向传递、同族复用、park 纪律、落脚重枚举、别把靶打崩** | **sapper-v2** |
| `playwright-cli` / `scopesentry` / `x-filename-skill` / `smoke-skill` | 工具型技能 | 既有 |

---

## 4. 节奏注入（planner 每轮看到的客观事实）

借鉴 sapper §2「按耗时升级」与 §7.0「family transfer」，planner 的 system 里现在有：

```
## 节奏参考（客观事实）
- 本任务剩余时间约 34 分钟
- 同族（a-）已完成 3 个（有产出 2 个）：a-05, a-03, a-12
- 同族通常同应用不同变体：可先看它们的结论/打法卡，带着已知入口开工；复用前先验证指纹是否真的同族。
```

以及前面几轮已经加的：
- `## 当前投入产出（客观计数）`：意图/事实/漏洞三个数；
- `## 已执行但零产出的方向` + `## 连接失败的记录`；
- `## 逐主机投入产出`。

**原则不变**：程序只给账，不给命令。派不派、换不换、park 不 park，由模型决定。

---

## 5. 对照表：两个参照系教了我们什么

| 维度 | ARTEX | sapper-v2 | QSight 现状 |
| --- | --- | --- | --- |
| 编排 | 双图（planner/worker）+ 冷热图 | commander/general/soldier 军团 + pane | 任务图 + Send 扇出（够用） |
| 记忆 | 分层折叠 + digest 展开 | title/summary/evidence 三层 | summary+detail；已加压缩 |
| 凭据 | 结构化 + 原文溯源校验 | 凭据即"跨服务弹药"，立即广播 | **已落地（本轮）** |
| 模型 | 单档 | 双档（smart/flash） | **基础设施已有，待配置** |
| 上下文 | compaction（85/90 协议） | worker 饱和回收 + 书面交接 | 每意图独立上下文 + 压缩 |
| 知识 | 上游 skill 目录 | KB 检索 + 同族传递 | 8 技能包 + RAG（已修中文检索） |
| 纪律 | — | 426 行 doctrine（节奏/升级/park） | **已落成 `sapper-doctrine` 技能包 + planner 节奏注入** |
| 自愈 | — | watchdog（纯脚本） | `tsec_guard.py` + reconcile |

---

## 6. 下一轮可做的配置层优化

1. **按角色配 `llm_profile`**：planner 用强模型、worker 用便宜模型（`--dry-run` 先看 token 预算差）。
2. **`max_steps` 动态化**：现在固定 20；sapper 是"按难度分级"。可以按意图类型给 8/20/40 三档。
3. **worker 的 `T_WORKER` 再收一档**：`pentest` 角色才需要全量；普通 worker 可去掉 `bash`/`sqlmap` 以外的重型工具以缩短 prompt。
4. **技能包按题自动挂**：识别到指纹（Next.js/HugeGraph…）时自动 `load_skill`，而不是等模型想起。
