# docs/305 · 评测模式状态同步与 flag 收口落地

## 1. 本轮问题

当前评测中：

- 14 已平台判对 `correct_flags=1/1, score=800`，但 task 仍 `running`、`bench_flags=0/1`、19M token；
- 03 已离线解出真实 flag，但旧 provenance 拒绝；
- 31/22/36 有 critical/high finding 但无 flag；
- 34 命中 decoy `flag{d3c0y_in_webroot}` 进入 picked；
- 队列仍有大量题，14 类 submitted 任务占用槽位。

## 2. 已落地

### 2.1 duplicate = 已正确提交

- `TSecBenchSubmitter` 捕获 `TSecError(duplicate)`：
  - 不再返回 ok=False；
  - 查询 platform challenges，带出 correct/total；
  - 返回 `ok=True, raw.duplicate=True`。
- `core.flags.try_submit`：
  - duplicate 视为成功；
  - candidate 标 synced，而非 rejected；
  - 更新 `task.bench_flags`（拿不到平台计数时用单调 +1 兜底）；
  - 调用 `objective.on_flag_accepted`，触发停任务。

### 2.2 submitted 任务释放

`tmp/sched_guard.py`：

- `solved` 之外新增 `submitted` 且 `correct_flags >= total_flags` 的题；
- 先调用 `/api/tasks/{id}/control` stop 本地任务；
- 再 `/api/tsec/close` 释放容器；
- 避免“平台已得分、本地仍 running、槽位被占”。

### 2.3 decoy 过滤

`bench/flags.is_plausible`：

- 新增 `d3c0y` / `dec0y` 拒绝；
- 防止 34 类 decoy 进入 picked/submit。

### 2.4 03 provenance

此前已落地：

- `has_provenance` 增加 fact / workspace；
- fact 或文件可作为离线 flag 出处；
- 避免 APK 离线解出的 flag 被 no_provenance 误杀。

### 2.5 任务契约与单 planner（之前已落地）

- task `mode` / `success_criteria`；
- 新增任务 JSX 支持 mode/完成标准；
- TSecBench Arena 自动任务 `mode=flag`；
- 单 planner 按模式注入，不新增多个独立 planner；
- flag 模式 completion 不允许 finding/impact 直接收口。

## 3. 测试

- 相关回归：45 passed
- 新增：
  - `test_tsec_duplicate_is_accepted_not_rejected`
  - 之前 `test_flag_provenance_accepts_offline_fact` 等
- 历史失败：工具面/结构/hints 等既有项。

## 4. 重启后预期

- 14 的 submitted item：
  - sched_guard 会 stop task + close 容器；
  - 释放并发槽位；
  - 不会继续烧 token。
- 后续 duplicate flag：
  - worker submit 会同步进度并停止任务；
  - 不会再出现平台已得分、task 还 running。
- 03 类新任务：
  - fact/workspace 可作为 provenance；
  - 允许提交/arena 补捞。
- 评测队列继续按 3 并发运行。

## 5. 重启后实际验证

- 14 的 arena item：`solved`，`correct_flags=1/1`，`score=800`；
- 14 的 task：已由 `control stop` 收口为 `stopped`，reason=`submitted_reconcile`；
- 14 不再继续烧 token，slot 已释放；
- 服务 health=200；
- keeper/sched_guard 已加载新代码；
- 当前评测继续运行。
