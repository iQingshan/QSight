# docs/294 · 通用 Harness 可行性评估（未改服务）

评估时间：2026-12-16 12:40
依据：docs/291（24 题日志）、docs/292（方案）、docs/293（已落地）、当前代码与测试。

## 0. 结论先行

- 方向可行：目标世代、guard 状态、artifact grant、flag 真值、workflow 兜底、闭卷 RAG 都已进入代码。
- 但当前版本是 **控制面 MVP**，还不是“24 题都能解”的版本。
- 主要提升会是：
  - 减少旧地址/旧 scope 的假失败；
  - 减少 16 类同族死循环；
  - 减少哈希/placeholder/decoy flag；
  - 减少多 flag 提前收口；
  - 降低跨任务经验污染。
- 仍不能保证解决：
  - 08/36/25/05 等“已到 impact，但缺最后一步具体提取”；
  - 24/21/02/28 等仍靠具体漏洞推理/验证；
  - 18/19/20/23/27 等 0 finding 题的发现能力；
  - 真实多 Agent handoff 与独立验证。

## 1. 已落地能覆盖的 TSecBench 失败模式

| 已落地 | 直接对应 | 预期 |
|---|---|---|
| TargetEpoch + rebind + policy/Egress 刷新 | 09 旧 IP 阻塞、16 旧目标混淆、adopt/resume 地址错位 | 高：消除工具层自伤 |
| GuardLedger prompt | 16 500 次 same_family；09 31 dead_path；24 20 same_family | 中：planner 能看到已耗尽 family；但仍是 prompt，缺硬停 |
| ArtifactGrant | 38 签名 fileUrl 指向桶 IP | 中高：只登记有签名/provenance 的 URL |
| FlagTruth/decoy/无出处校验 | 38 哈希、17/34 decoy、05 猜测值 | 高：非法候选不再提交平台 |
| objective 全 flag 完成 | 多 flag 提前收口 | 高：语义正确 |
| web_blackbox 兜底、交付清理旧 open | 38/31/17/35/01 等 last_mile 误分类 | 中：少了错误 playbook，但仍需提取链 |
| 评测闭卷 RAG | 文章 2 的闭卷/防污染 | 中：评测隔离 |
| 角色必须 subagent | 文章 1 的 multi-worker | 低-中：目前是提示，不是硬验收 |

## 2. 当前版本解决不了的部分

### A. 16: guard 只提示，没有硬熔断
- 现在把 8 条最近 blocked + exhausted family 放进 planner prompt；
- 但 `same_family` 仍然只做拒绝，不强制任务退出/换链；
- 152 轮、51.2M 的极端循环仍可能重演。
- 需要硬 loop breaker。

### B. 09: runner 已有新 policy，但在跑的 worker 上下文可能仍是旧 policy
- `Manager.rebind_target` 更新了 `TaskRunner.policy`；
- 已存在的 worker `ToolContext` 在 `derive()` 时持有旧 policy 引用；
- 升级后才能新建的 worker 会用新 policy；在途 worker 不会自动换。
- 需要：
  - 迁移时取消/重建在途 worker；
  - policy 改为可热替换的容器/代理对象，而不是对象引用复制。

### C. 08/36/25/05 等：只做到“发现”，没做到“提取”
- 08：SQLi → 还没有强制 verify_sqli 提取；
- 36：Actuator/heapdump → 还没有下载 heapdump 并提取；
- 25：postinstall/npmrc/Verdaccio → 还没有 signing key 提取链；
- 05：APK/导出组件 → 还没有真实 flag 提取；
- 这些不是泛化 prompt 能保证的，需要 ChainState + extractor 强制。

### D. 24/21/02/28：仍依赖具体漏洞推理
- 24 身份/SharePoint；21 身份；02 EVM；28 SSRF；
- 本轮没有对应能力工具/链的强制编排，仍可能卡在 401/候选验证。

### E. 18/19/20/23/27：0 finding
- 仍需要发现能力、协议/客户端分析、真实入口提取；
- workflow 兜底只是避免误路由，不自动产生发现。

### F. 真实 handoff
- 目前只是角色提示“必须调用 subagent_run”；
- 没有父级强制验收，也没有“没有 handoff 不准交付”的硬门禁；
- 37 题 handoff=0 的历史状态仍可能复现。

## 3. 对照两篇文章的“真正可行性”

### 文章 1：Harness 决定差距
已做：目标世代、guard 状态、flag 真值、RAG 隔离。
仍缺：
- 确定性代码调度链（目前还是 goal + prompt）；
- 独立 readback/platform 对账；
- 多 Worker 强制收敛；
- 状态迁移时在途 worker 的重建。

### 文章 2：规范博弈 / 边界
已做：flag 真值、decoy/hash 校验、闭卷 RAG、精确 artifact grant。
仍缺：
- 任务级授权边界动态化的完整测试；
- “没有平台 accepted 不得结束 objective”的端到端测试；
- 跨任务/平台边界的系统审计回归。

## 4. 下一阶段最小闭环（不改变方向）

### P0
1. 硬 loop breaker：
   - 连续 N 轮只产生 blocked 或无新 finding/flag → 任务换链/停止；
   - accepted 条件不依赖 LLM。
2. 迁移时 worker 上下文重建：
   - 取消在途旧 host 意图；
   - 新 worker 使用新 policy；
   - 或 policy 使用可变 cell，让旧 ref 也看到新对象。
3. ChainState/Extractor 强制：
   - impact-proven + delivery 时只允许 extract；
   - 工具级 oracle；flag accepted 才关闭；
   - 08/36/25/05 作为通用回归。
4. 独立 verifier：
   - parent 必须消费 subagent handoff 结果；
   - verifier 不能与 source 共享上下文；
   - handoff 缺失不能标记完成。

### P1
- identity/业务/Source/Protocol 的角色路由；
- coverage 深度门禁；
- 目标迁移后的资产/事实重建；
- workflow 的 web_blackbox 与 last_mile 历史刷新。

### P2
- 37 题、同模型、6h A/B；
- 指标只看 accepted flag、impact→flag 转化、blocked 率、handoff 率、旧 host 错误。

## 5. 可行性判断

**可行，但不是当前就能解决所有 24 题。**

- 当前版本可以显著降低“自伤型失败”：
  - 地址迁移；
  - guard 状态不可见；
  - 非法 flag；
  - 多 flag 提前完成；
  - 跨任务 RAG 污染。
- 但 TSecBench 未完成的核心仍有：
  - 长链提取；
  - 具体 0-day 推理；
  - 独立验证；
  - 0 finding 题的发现能力。
- 建议先用 09/16/38/25/08/36 做小规模回归，确认：
  - 09 旧 host 不再阻塞；
  - 16 不再 500 次 same_family；
  - 38 可跟随签名 artifact；
  - 25/08/36 能否进入强制 extract；
  - 非法 flag 不再提交；
  然后再跑全 37 题，避免再出现“6h 后才发现问题”。
