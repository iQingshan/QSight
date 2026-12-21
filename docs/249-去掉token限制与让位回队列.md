# docs/249 · 修复两起"任务早早结束"：去掉 token 限制 + 让位/不可用必须回队列

> 用户反馈：bctf2026-23 显示只用了 8552 token 就结束；bctf2026-25 一分钟就停了。
> 要求：**不要 token 限制，最多限制时间**。没有改动题目/容器/评测内容。

## 一、23 号：不是 8552 token，而是 1,516,555 token 撞了预算

```
tasks.token_used = 8552（UI 显示）
llm_records 实际：103 次调用，prompt 1,491,337 + completion 25,218 = 1,516,555
```

- `tasks.token_used` 只在 **plan 轮**写；这题 `rounds=1`（intake+plan#1 之后就没有再 plan），
  所以 UI 一直停在 8552。真实开销在 worker 轮里快速涨到 1.5M（prompt 平均 14.5k/次 × 103）。
- docs/246 P0-4 刚把 `QS_TASK_TOKEN_BUDGET=1.5M` 从"软提示"变成 arena 的**硬让位**：
  05:11:02 `_watch` 判 `_over_tok` → "单题 token 预算 1.5M 已用尽 → 让位"。
- 之后 `_solve` 在 `_watch` 返回后没有识别 `watch_exit=yield_no_gain`，继续走
  `status=retry → _has_payload=False → attempt>=max_attempts → failed`：
  让位没有回队列，容器释放、任务 5 分钟就"结束"。

## 二、25 号：1 分钟被"目标不可用"误杀

```
05:15:03 目标不可用，提前止损 | 最近 25 次请求里 15 次 5xx/无响应 → 停本题（回队，容器关闭）
```

- 容器刚起时后端短暂 502（worker 自己都测到 "nginx 前置、upstream 不可达"），
  `unhealthy_window=30、unhealthy_min_bad=15` 在前 30 秒就触发了；
- 同 23 号：`_watch` 把 item 设成 target_unhealthy 并 append 回队列，但 **没有释放容器**；
  `_solve` 同样没识别该退出，继续走 failed 分支 → 一分钟结束。

## 三、修复（按"只按时间限制"）

| 改动 | 文件 |
|---|---|
| **删除 token 预算硬让位**（`_over_tok` / "单题 token 预算 … 已用尽"）；只保留时间类：`per_task_timeout_s`、`NO_PATH_YIELD_S`、`HARD_CAP_S`、进展续期 | `qsight/bench/arena.py` |
| `budget_state()` 恒返回 `("", False)`：不再给 planner 注入 token 预算提示 / 不再触发 `converge`（intent 收紧） | `qsight/graphs/planner_context.py` |
| `.env`：`QS_TASK_TOKEN_BUDGET=0`（0 = 不限制） | `.env` |
| **让位/冷退/目标不可用 真正回队列**：yield_no_gain 分支 append `_pending`；`_solve` 在 `_watch` 返回后若 `watch_exit ∈ {yield_no_gain,target_unhealthy,cold_exit,yield_exit,budget_exit}` 直接 return（不再落到 failed）；冷退/不可用分支补 `_release(code)` | `qsight/bench/arena.py` |
| **目标不可用判定加 3 分钟宽限**：`tick%5==0 and time.time()-_watch_t0>=180` 才查 5xx 密度（容器启动期 502 不再误杀），触发后释放容器并回队 | `qsight/bench/arena.py` |
| **`tasks.token_used` 实时写回**：`_watch` 每 30s 从 `llm_records` 求和更新，UI 不再显示 8552 而实际 1.5M | `qsight/bench/arena.py` |

> 时间限制保持不变：单题 slice 20 分钟、无进展 20 分钟/无"离 flag 更近"25 分钟让位（现在真的回队列）、
> 单题硬上限 60 分钟、进展最多续 2×10 分钟。

## 四、验证与重启

- 新增 `tests/test_generic_249.py`（4 条）：arena 无 token 预算门、watch 退出回队列而非 failed、
  `budget_state` 即使设了 budget 也不生效、时间限制仍在；
- 更新 `tests/test_generic_246.py`（原 token 预算断言改为"不存在"）与
  `tests/test_planner_context.py`（token 预算不再产生提示/收敛）；
- 相关套件：`test_generic_249/246` + `test_planner_context` = 18 passed；
  248/227/224/209/structure = 36 passed（仅既有 `hints.py` 行数上限 1 条失败）；
- 服务重启（pid 25696，health 200）；keeper 自动 `/api/tsec/run` 重开队列（picked 33），
  已停的 23/25/07 回到队列等待重跑；当前 3 容器在跑（09/27/28），token_used 实时更新
  （09 已 886k、27 已 1.98M，均未被 token 预算打断）。
