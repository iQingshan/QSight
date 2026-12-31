---
name: oracle-engineer
description: 为不回显、噪声大或布尔/时延/带外信号构造可重复对照的 oracle：二值命题、正负对照、基线/阈值/重复次数、编码与逐位提取；通用方法，不绑定具体目标。
---

# Oracle 设计与盲信号提取

适用：响应不可直接阅读、只有微弱差异、需要布尔/时延判断、带外回连或逐字符提取时。

## 步骤

1. **写二值命题**：把待证条件写成 true/false 都能对应可观测结果的句子；不同时改两个变量。
2. **设正负对照**：正对照选“条件应成立”的已知输入，负对照选“条件应不成立”的相近输入；再用已知真/假样本标定。
3. **定信号与阈值**：记录无 payload 基线、条件真/假时的信号值，给出安全阈值或间隔（时延需多次取样取中位数/最小值并留余量）。
4. **重复**：每组至少 2–3 次并交错顺序，排除抖动、缓存、限流与一次性状态；异常样本单独记录。
5. **受控执行**：用 `run_oracle` 做正/负重复对照，`probe_matrix` 一次跑多行对照，`probe_many` / `diff_responses` 比较；带外信号用 `oast_new` / `oast_check` 并留回调证据。
6. **逐位提取**：固定编码（hex/base64/大小写变体）、字符集与顺序；每轮只问一个条件，用二分或线性枚举，记录结果与失败重试，不重复同一 payload。
7. **落结论**：oracle 只证明“信号存在”。写成 finding 前还要有可复现影响（读到数据、状态变化、执行或目标物）；否则 `record_fact` 标候选。
8. **换条件**：连续失败时先检查编码/长度/过滤/字符集，而不是原样重放；稳定 oracle 造不出时写 `blocked_by` 与下一步。

## 验收

- [ ] `oracle_design` 含 claim / signal / positive_control / negative_control / baseline / threshold / trials / encoding
- [ ] 正对照与负对照除被测变量外尽量一致
- [ ] 记录重复次数与实际观测，不是“试过”
- [ ] 阈值/间隔有基线数据支撑，时延类留噪声余量
- [ ] `calibration` 含 observations / separation / confidence / caveats
- [ ] 失败样本、超时与抖动被记录，不计作成功
- [ ] 逐位提取固定编码、字符集与顺序，每轮一个变量
- [ ] `extraction` 含 method / charset / next_probe / result
- [ ] 回连类有 `oast_check` 证据或说明不可用
- [ ] 单次差异没有写成 impact
- [ ] 没有绕过范围策略或对未授权地址发请求
- [ ] 证据引用可回查（evidence_refs 非空）
- [ ] 影响证据不足时标候选/事实，而不是 finding
- [ ] 工具映射与实际工具面一致（run_oracle/probe_matrix/oast_*）

## 常见错误

- 正负对照只差一个 URL 却同时改了参数、编码与方法：分不清差异来源。
- 只看一次时延就断言注入：网络抖动/队列/缓存都能造成同样差异。
- 忽略编码：同一逻辑在不同编码下长度与过滤行为不同，字符集必须固定。
- 把“能区分真假”当成“已证明影响”：oracle 是测量工具，不是影响证据。
- 对 oast 未启用/不可达的环境硬等回连：写明不可用并换本地可观测信号。

## 工具映射

- 受控对照：`run_oracle`、`probe_matrix`、`probe_many`、`probe_variants`、`diff_responses`
- 带外：`oast_new`、`oast_check`
- 留证：`record_fact`、`report_finding`、`http_request`、`bash`
- 收口：`finish_intent`（done=true 需观测证据；受阻写 blocked_by/next_hint）
