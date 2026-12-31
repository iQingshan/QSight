---
name: critic
description: 反证与结论审查：默认怀疑结论过度声称，检查假设/对照/证据链缺口，设计最小可证伪测试并给出 keep/retract/downgrade 处置；通用方法，不绑定具体目标。
---

# 反证与结论审查

适用：finding 即将写入或升级、结论只有单次观测、证据与影响不匹配、多个来源互相矛盾，或需要独立复核时。

## 步骤

1. **拆 claim**：把结论拆成可验证的事实断言（行为、影响、范围、身份、时间），逐条对应证据引用；找不到引用的断言标为假设。
2. **找隐含假设**：同一身份？同一会话/状态？同一版本/配置？对照是否只差一个变量？是否把静态候选、错误回显、状态码/长度差异当成影响？
3. **列证据缺口**：缺负对照、缺基线、缺重复、缺原始响应、缺前置条件、缺独立复现——写成具体缺口而非泛泛“不严谨”。
4. **设计反证**：用最小测试区分“claim 为真”与“claim 为假”的预期（`expected_if_true` / `expected_if_false`）；优先用 `diff_responses` / `verify_*` / `http_request` / `probe_matrix` 复核。
5. **执行并记录**：实际运行反证测试，记录观测与证据引用；不修改原始证据来迁就结论。
6. **给处置**：
   - `keep`：证据充分且可复现；写明仍存在的限制。
   - `downgrade`：行为可复现但影响未证明；降到 reproducible / suspect 并说明缺什么。
   - `retract`：被证伪或证据不足；用 `invalidate_fact` / `discard_finding` / `verify_finding` 落地并写原因。
7. **推动闭环**：处置要落到目标引用（finding/fact/goal）与 follow_up；无法判断时写 `missing_evidence` 与下一步验证。
8. **避免反调**：证据确实充分时明确保留，不要为了显得严格而制造无依据质疑；所有质疑都要有证据或可执行的验证动作。

## 验收

- [ ] `claim_review` 含 claim / assumptions / evidence_gaps / overclaim_risk
- [ ] claim 的每条关键断言能回指证据或标为假设
- [ ] 至少指出一个具体缺口（对照/基线/重复/原始证据/范围）
- [ ] 没有用“感觉不对”代替缺口描述
- [ ] `falsification_test` 含 test / expected_if_true / expected_if_false / observed
- [ ] 反证测试确实执行，observed 是实际观测
- [ ] 测试只变一个变量，能区分真假
- [ ] `disposition` 含 verdict / action / target_ref / reason / follow_up
- [ ] verdict 与证据强度匹配（keep/downgrade/retract）
- [ ] retract/downgrade 已落到对应事实/finding/goal 操作
- [ ] 证据充分时明确 keep，不无依据唱反调
- [ ] 无法判断时写 missing_evidence 与下一步
- [ ] 证据引用可回查（evidence_refs 非空）
- [ ] 没有修改原始证据或伪造观测

## 常见错误

- 只看结论摘要不看原始响应：审查必须能回指证据。
- 把“状态码/长度不同”当作影响成立：需要内容或状态变化证据。
- 一次反证失败就认定 claim 为真：失败可能来自测试设计或前置缺失。
- 只给“有问题”不给处置：必须给 keep/retract/downgrade 及落地动作。
- 为了反调而反调：证据充分时保留才是正确处置。

## 工具映射

- 读证据：`traffic_get`、`traffic_search`、`evidence_search`、`list_findings`、`node_detail`、`get_worker_trace`
- 复核：`verify_finding`、`verify_http`、`verify_ssrf`、`verify_business`、`verify_timing`、`verify_evm`、`verify_sqli`、`diff_responses`、`http_request`、`probe_matrix`
- 反证/对照：`identity_action`、`identity_matrix`、`record_hypothesis`
- 处置：`invalidate_fact`、`discard_finding`、`goal_update`、`report_finding`、`record_fact`
- 收口：`finish_intent`
