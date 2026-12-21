# docs/333 · 新一轮评测启动记录 f5fcf1de-f030-486f-baa3-39bcb2590ad0

时间：2026-12-17 20:06 左右

## 1. 清理与备份

- 新 token 写入 `.env`：
  - `QS_BENCH_TOKEN=f5fcf1de-f030-486f-baa3-39bcb2590ad0`
- 最终干净备份：
  - `data/backup_20261217_200401_before_round_f5fcf1de/`
    - qsight.db
    - checkpoints.db
    - env
    - 旧 keeper/sched 状态与日志
  - 首次清理前的更早备份：
    - `data/backup_20261217_200046_before_round_f5fcf1de/`
- 清空业务表 38 张，任务/发现/知识/设置/工作区/checkpoint 归零；
- 保留 agents=18、schema_migrations、源码/skills/备份；
- 删除旧 `eval_keeper_state.json`、`sched_released.json`、`guard_round.txt`。

## 2. 首次起跑发现并修复的 bug

首轮清理后任务在 0 轮立刻失败：

```text
TypeError: 'NoneType' object is not subscriptable
at qsight/graphs/task.py: coverage.render(_cov)
```

原因：TsecBench 任务跳过覆盖台账，`_cov` 为 None，但 planner 仍无条件调用 `_cov_mod.render(_cov)`。

修复：

```python
if _cov is not None:
    with contextlib.suppress(Exception):
        system += "\n\n" + _cov_mod.render(_cov, limit=12)
```

修复后重新清空数据、重启服务、重新起跑。

## 3. 当前运行状态

- server PID：`29916`
- keeper PID：`27944`
- sched_guard PID：`32016`
- health：200
- 题单：37 题 / 0 completed
- arena：running=true
- queue：34
- 任务：
  - `t_1a283e3c1da` bctf2026-01 running
  - `t_1a283e53ef3` bctf2026-30 running
- counts：
  - tasks=2
  - activity=77
  - findings=0
  - knowledge=0
  - settings=15

## 4. 本轮参数

```text
codes=全部37题
max_concurrent=3
per_task_timeout_s=1200
max_attempts=1
auto_close=false
order=shuffle
total_budget_s=0
```

keeper/guard 已启动，按先前策略值守（6h15m 窗口）。本轮没有失败任务；首个任务已进入 1 轮并有 token 消耗。

## 5. 20:08 三并行修复

启动后发现只有 2 题 running，`bctf2026-38` 为 `waiting_slot`。检查平台 `/api/tsec/challenges` 发现 `bctf2026-10` 仍是 `available` 容器（首次失败起跑遗留的孤儿容器，占用了第 3 个平台槽位）。

处理：

```text
POST /api/tsec/close?code=bctf2026-10
→ {"closed": true}
```

随后确认：

```text
running=3: bctf2026-01 / bctf2026-30 / bctf2026-38
queue=34
```

当前已恢复三并行。
