# docs/323 · 差异化模块落地与当前 Review

时间：2026-12-17 04:05 左右

## 本轮新增（模块层）

### Proof Object 2.0

`qsight/core/proof_object.py` + `tests/test_proof_object.py`

- claim / scope_asset / minimal_request
- positive_control / negative_control / counterevidence / oracle
- proof_level / proof_basis
- evidence_refs / quotes
- retests / capabilities_used/gained / assumptions / expires_if
- certificate_digest / prev_digest / sequence / chain
- store_proof 持久化、get/list、链验证
- verify_against_store：逐字 quote 与 ref 校验
- 离线 verify/serialize
- 29 tests passed

### 信息增益规划

`qsight/core/info_gain.py` + `tests/test_info_gain.py`

- CapabilityState（held/required/closed）
- score = P × impact × info_gain / cost
- rank_hypotheses：exploit/explore 槽位、diversity penalty、novelty
- Bayesian posterior update
- 78 tests passed

### Capability Transfer

`qsight/core/capability_transfer.py` + `tests/test_capability_transfer.py`

- 从 held+observed capability 生成通用 pattern
- 脱敏/scope-aware/expiry/revoke
- search_patterns
- instantiate_as_hypothesis 永远 unverified
- 14 tests passed

合计测试：

```text
121 passed
```

## Review：当前真实不足

### 1. 三个差异化模块还没有接入执行路径

- `proof_object.py` 还没有被 `verify_finding` / report / goal proof 自动调用；
- `info_gain.py` 还没有被 planner 用来重排 hypothesis；
- `capability_transfer.py` 还没有在任务启动/规划时自动检索并注入假设。

所以现在它们是：

> **已验证的模块库，不是已经生效的差异化能力。**

### 2. 要让差异化真正生效，最小接入点

1. `verify_finding` 成功后：
   - 自动 build/store Proof Object；
   - proof certificate 绑定 finding；
   - report 显示 certificate 摘要。
2. planner 每轮：
   - 读取 open hypotheses；
   - 调 rank_hypotheses；
   - 优先派信息增益最高的假设；
   - 用 update_posterior 更新。
3. task 启动/新目标：
   - search_patterns 当前 scope；
   - 只生成 unverified hypothesis；
   - 不直接给结论。

### 3. 其他早期优化点

- 当前 `knowledge_fts` 损坏，RAG 检索需要修复/重建；
- `tools.py` 行数结构债务仍在；
- 全量测试还没有全绿；
- Docker 真实容器执行按用户要求暂缓，留虚拟机；
- 真实 Playwright 端到端只验证了 bridge smoke，真实登录/takeover 完整 E2E 待做；
- ARTEX 同批盲测仍未做。

## 当前结论

差异化能力的模块和测试已完成：

- Proof Object 2.0
- 信息增益规划
- Capability Transfer

但距离“超过 ARTEX”还差最关键的一步：

> **把这些模块接进 verify / planner / task 执行链。**

如果不接线，它们只是库，不会提升当前任务的决策和证据质量。
