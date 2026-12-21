# docs/156 — 一个任务只允许一个「会停它」的 watcher

来源：bctf2026-24 在重启续跑后 21 分钟被判 `unfinished`（`watch_exit=task_stopped`，
`terminal_reason=arena_watch_exit`），题目从队列里消失、槽位白丢，flag 一个没拿到。

## 时间线（全部来自 DB 与 arena state，不含推测）

| 时刻 | 事件 |
| --- | --- |
| 16:29 | 上一轮的 `deadline_at`（`item["deadline_at"]=1797006561`） |
| 16:50 | 重启后 `run()` → `_adopt_all_running` 看到该题任务还是 `running`，挂了 **watcher A**（30 分钟窗口） |
| 16:58 | 队列轮到它，`_solve` 续跑（`manager.resume`）并挂了 **watcher B**（30 分钟窗口） |
| 17:19:57 | watcher A 到点 → `manager.stop(reason="arena_watch_exit")` |
| 17:19:57 | 任务转 `stopped`；watcher B 下一 tick 看到终态 → `break` → item = `unfinished` |

**watcher B 明明还有 9 分钟预算，却被 watcher A 的表定死了。** 根因不是超时策略，
而是"同一任务被两个 watcher 同时监管，各自算各自的 deadline"。

## 两条判据（通用，不依赖题型）

1. **队列拥有者优先**：`_adopt_all_running` 跳过 `self._pending` 里的题 ——
   这些题 `_solve` 会接管/续跑并自己挂 watcher，它才是占槽位、算预算的那一个。
   接管（docs/132 ①）只保留给**队列之外的活任务**：flag 已经落库但队列还没轮到它，
   需要有人把 flag 交出去。这个原始动机不变。
2. **生死权唯一**：`_watch(stop_on_exit=...)`。纯接管者传 `False`：
   到点只脱钩（`watch_exit=adopt_detached`），**绝不** `manager.stop` 别人的活任务。
   另外 `_watch_owner[task_id]` 用 token 登记 —— 第二个 `stop_on_exit=True` 的
   watcher 会被自动降级为只提交。判重必须按 **task_id + token**，不能按题号：
   重复 watcher 恰恰是同一道题挂了两个。

`_stop_task` 与 watcher 收尾都会释放 owner，下一轮（回队/重开）才能重新登记。

## 为什么不是"把 adopt 的超时调长"

那只是把 17:19 变成 17:28，仍然是**用别人的表定生死**：任何窗口配置都可能在
`_solve` 的窗口内到点。要让"谁占槽位谁负责"成为结构约束，而不是数值巧合。

## 验证

`tests/test_arena_owner_156.py`（5 条）：队列内的题不接管、队列外的活任务照常接管、
接管者到点不停任务、第二个 watcher 被降级且抢不走 owner、收尾释放 owner。
全量：822 passed, 1 skipped。
