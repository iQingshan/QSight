# docs/241 · 6h 窗口内掉并行定位：`YIELD_MAX` NameError + 异常路径容器泄漏

> 触发：goal round 9（00:23–01:18）发现只有 2 个任务在跑、`waiting_slot` 卡住、容器 32 仍 alive。

## 现象

```
01:18  arena=True · queue=26 · running 真实 = 2（17 / 35）
       items: running 3-4（含 28、02 的旧记账残留）, waiting_slot 2 → 1
       alive containers: 17 / 32 / 35   ← 32 的 task 已停，但容器没释放
item bctf2026-32: status=queued, error="NameError: name 'YIELD_MAX' is not defined"
task 32: 16:49 NameError → 17:09 container_closed → stopped
```

## 根因

1. **`YIELD_MAX` 只在 `_watch()` 里定义**（局部变量），但 `_solve()` 的 rich-retry 分支
   （`if _rich and int(item.get("yields") or 0) < YIELD_MAX:`）也引用了它 →
   有产出但没 flag 的题走到这里就抛 `NameError` → `_run_all` 按"调度异常"回队。
   容器**没有释放**（异常分支只停任务 + 回队）→ 平台 3 个容器实例被占死 →
   后面的题 `waiting_slot` 永远拿不到 → 只剩 2 并行。
2. 同类：`hard_timeout` 分支也只停任务、不释放容器。

## 修复

* `qsight/bench/arena.py`：`YIELD_MAX = 2` 提到**模块级**（`_watch` 内局部同名仍可用）；
* 调度异常回队 / 硬超时两个分支补 `await self._release(code, why=...)`，不再泄漏容器；
* 新增 `tests/test_arena_241.py`（2 条：YIELD_MAX 模块级、两条异常路径都 release）。

## 现场处置（只做运维动作，不改题/不改分）

* 手动 `POST /api/tsec/close?code=bctf2026-32` 释放泄漏的容器；
* 重启服务加载修复（服务 pid 32736），keeper 自动 `arena restarted picked=32`；
* 重启后 17 / 35 已是 `failed（预算已耗尽 2/2）`，但本地 task 仍 running（容器已 stop）→
  通过 `POST /api/tasks/{id}/control {action: stop}` 清理两条孤儿任务；
* 结果：3 个容器恢复满槽（09 / 32 / 33）、3 条任务 running、queue 29。

## 当前

```
01:23  running tasks: 09 / 32 / 33（3 条）· arena=True · queue=29
       solved=5（04、06、12、30、40）· failed=3（17、25、35）
       alive: 09 / 32 / 33
```
