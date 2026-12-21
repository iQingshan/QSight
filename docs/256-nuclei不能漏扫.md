# docs/256 · nuclei 不能漏扫（基线扫描自动派单 + 常驻绑定）

> 用户：不要漏扫 nuclei。此前虽然实现了 `nuclei_scan` 且二进制可用
> （`C:\Users\123\pd-tools\nuclei\nuclei.exe`，模板库 True），但它不在 worker 白名单/profile 中，
> 只有意图文本恰好写出 "nuclei" 才可能被按需绑定——**大概率整轮没跑过**。

## 改动

1. **工具常驻绑定**：`core/agents.py`
   - `nuclei_scan` 加入 `probe` 与 `exploit` 两个 profile（不是只在关键词命中时才给）；
   - 基线：web 侦察/利用意图默认带 nuclei；`nuclei_scan` 仍在 `T_WORKER` 白名单内。
   - 实测绑定：`枚举入口与指纹` → 含 nuclei；`用漏洞 #4 取目标物：越权` → 含 nuclei。
2. **自动派单（不靠模型想起来）**：`graphs/task.py` 新增 `_dispatch_nuclei(ctx, store, task_id)`，
   在 **plan 与 refill** 两处、`_dispatch_coverage` 之前调用（**不经过 bench early-return**，评测任务也生效）：
   - 条件：任务还没有 "nuclei 基线扫描" 活动（每任务一次）+ 至少有一个 http(s) 已知入口（最近 exchanges 的 scheme://netloc，最多 3 个）；
   - 创建意图 `nuclei 基线扫描：对 <hosts> 跑模板扫描（命中须复现）`（technique=nuclei、priority=82、steps=10）：
     * 步骤 1：`nuclei_scan(targets=[...], timeout_s=300)`（不改参数/范围，基线能力）；
     * 步骤 2：对命中用 `http_request` 复现并写 finding；不可用/无命中写否定事实，不重复扫；
   - 活动写 "nuclei 基线扫描"，避免重复派单。
3. **worker 提示词**：新增 "web 入口已确认时，先跑一次 `nuclei_scan`（系统级基线，不能省）；命中须复现后再 report_finding；nuclei 不可用/无模板就写事实并继续；同一入口不要反复重扫"。

## 验证

- 在 DB 副本上实测 `_dispatch_nuclei`（task 27）：返回 1，创建了
  `nuclei 基线扫描：对 http://10.0.163.1:3000 跑模板扫描（命中须复现）`，
  payload 含 `nuclei_scan(targets=["http://10.0.163.1:3000"], timeout_s=300)`；
  活动出现 "nuclei 基线扫描"；`worker_tools_for("nuclei 基线扫描…")` 含 `nuclei_scan`；
- 新增/更新测试 `tests/test_generic_255.py::test_nuclei_is_never_missed`（工具常驻、自动派单源、plan+refill 两处调用、prompt 要求）；
- 相关套件本轮 **68 passed / 1 failed**（唯一失败为既有 `core/hints.py` 行数上限）；此前 40 条 targeted 亦通过；
- 服务已重启（见收尾）。

## 备注

- `httpx_probe`/`subfinder_enum` 二进制也在（`C:\Users\123\pd-tools`），继续按关键词按需绑定；`ffuf_scan`/`dalfox_scan` 用 Python 内实现；
- 未改题目/任务/评测；重启由 keeper 自动续跑当前轮。


## 追加（docs/258）：按用户新口径回滚

用户明确：**没有 Python 调用库的工具暂不集成，等统一 Docker 运行环境之后再谈外部工具**。
因此 nuclei / httpx / subfinder 的 worker 绑定、自动 nuclei 派单、prompt 基线指令已在代码里回滚；
`tools_arsenal.py` 的实现保留但不再绑定（后续 Docker 阶段重启）。ffuf_scan/dalfox_scan 为 Python 内实现，保留按需绑定。
