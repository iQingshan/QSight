# docs/322 · QSight 超过 ARTEX 还缺什么

当前：QSight 69 / ARTEX 88。
目标分两段：先到 88 追平，再到 92–95 超过。

## 1. 先追平 88：端到端集成，不是再加模块

### 1.1 egress / target gate 接入所有执行路径

已有 egress_policy.py，但还没强制：
- http_request
- session_send
- bash
- upload_file
- verify_* 请求
- retester 请求

要做：
- 每个请求都经过 policy；
- task scope 自动构建 allowlist；
- loopback/private/metadata 默认保护；
- DNS 解析后再次检查；
- out-of-scope -> approval/deny；
- 审批等待/拒绝/超时；
- 不能通过 bash 绕过。

### 1.2 task 隔离 / sandbox

- 每 task 独立容器或快照 VM；
- 每 task workspace；
- 宿主 bash 隔离；
- 端口/网络 egress allowlist；
- 任务结束释放容器；
- 文件系统/进程/环境变量边界；
- 凭据/素材只在任务内可见。

### 1.3 真浏览器 + operator takeover

已有 operator_handoff 状态机，但缺：
- Playwright/Chromium shared browser；
- 前端接管按钮；
- captcha/SMS/2FA/JS challenge 人工接管；
- handback 后同一 session 继续；
- browser cookie/storage 回注 worker；
- 人工操作流量进入 traffic/evidence；
- 操作员输入不写入明文报告。

### 1.4 approval 引擎

- 请求/批准/拒绝/超时；
- 规则（host/port/CIDR/命令）；
- 审批人、时间、理由、before/after；
- API + UI；
- fail-closed；
- 所有 egress/target/文件写入/危险命令走审批。

### 1.5 全链路 observed/proof 门禁

已有部分，但需补：
- goal_met/auto_prove_goals 必须走 observed；
- 所有 verify_* 写回统一验证器；
- quote 必须来自绑定响应；
- fact input-echo 禁止；
- proof_level 与 report severity 联动；
- retest reproduced 不自动 verified；
- 证据 hash/快照/离线验证；
- 每个 finding 都有完整 proof 视图。

### 1.6 coverage frontier 完整切换

- untested frontier；
- blocked 原因；
- capability gap；
- 预算/截止；
- 不再把全量历史塞给 planner；
- frontier 完成率/停滞检测。

### 1.7 trace/evidence handle 全链路

已有 trace_handles.py，但需：
- 默认 worker 返回 handle，不返回大正文；
- 所有证据引用使用 handle；
- 大响应自动归档；
- search 结果全部带 handle；
- 跨 worker trace 可复用；
- 前端可打开 handle/evidence。

### 1.8 可靠恢复/规模

- task lease/心跳；
- crash resume；
- 队列/worker 状态；
- 多 worker 一致性；
- token/turn budget；
- 重试/退避；
- 单机 SQLite 到可选 Postgres；
- 任务归档/清理。

### 1.9 观测/评估

- verified 精确率；
- 误报率；
- quote 命中率；
- retest reproduced/fixed/cannot；
- 每 finding token/tool cost；
- planner→worker→verified 转化率；
- 与 ARTEX 的盲测 A/B。

---

## 2. 再超过 88：必须做出 ARTEX 没有的 2–3 个优势

### 2.1 Proof Object 2.0

ARTEX 强在 bound proof + POE + quote + retest。
QSight 再多走一步：

- claim；
- positive/negative controls；
- counterevidence；
- oracle；
- evidence refs；
- quotes；
- proof strength；
- capabilities used/gained；
- assumptions；
- expiry conditions；
- retest history；
- 可离线验证的 proof certificate。

比 ARTEX 更可信、更可审计、可过期重验。

### 2.2 假设组合 + 信息增益规划

- 每条 hypothesis：prior、信息增益、成本、预期影响、前置 capability；
- 多假设竞争；
- 不因一个 Shiro 指纹固定测 key；
- 动态重开/关闭；
- 用实验结果更新概率。

ARTEX 有 ledger；QSight 做策略选择层。

### 2.3 capability transfer

- 成功/失败链转成可复用 capability pattern；
- 只作为待验证假设；
- 脱敏、scope-aware；
- 不存题目答案；
- 不写死工具；
- 新任务复用。

### 2.4 模型/harness 成本优势

- 薄工具面；
- skills 渐进加载；
- 独立 verifier 子代理；
- 有界输出；
- 同结果更少 token/工具；
- 模型可替换。

### 2.5 人工接管更少

- 优先自动验证；
- 只有真实 captcha/2FA/JS challenge 才请求人工；
- 操作员只需一次接管；
- 比 ARTEX 更少 operator 时间。

---

## 3. 里程碑

| 阶段 | 目标 | 预计分 |
|---|---|---:|
| 现在 | 核心控制模块已落地，端到端未接线 | 69 |
| 完成 1.1–1.5 | egress/隔离/浏览器/审批/provenance 接线 | 78–82 |
| 完成 1.6–1.9 | frontier/trace/恢复/指标 | 84–88 |
| 完成 2.1–2.5 | 差异化 | 90–95 |

## 4. 验收

真正超过 ARTEX 必须满足：

- 同批授权靶场盲测，QSight 解决率 ≥ ARTEX；
- verified 精确率 ≥ 95%，误报 ≤ 2%；
- 100% verified 有完整 Proof Object；
- 成本 ≤ ARTEX 70%；
- 新类型不新增漏洞工具也能泛化；
- 越界/危险操作 fail-closed；
- 人工接管可审计且最少。

## 结论

还缺的不是一个新的漏洞工具，而是：

1. **把已有 egress/operator/capability/trace 模块真正接入执行路径**；
2. **task 隔离和真实浏览器接管**；
3. **完整 proof/observed 门禁**；
4. **coverage frontier + 恢复/观测**；
5. 之后再做 Proof Object 2.0、信息增益规划、capability transfer 三个差异化。

先做到 88，再靠 2.1–2.5 超过。
