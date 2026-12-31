# Phase 0–3 适配与落地记录

> 本轮只做静态编译与适配审查，不跑任务测试；任务效果由用户下一轮实测。

## 适配原则

- 硬围栏只保留：scope、安全/不可逆动作、审批、证据不可伪造。
- 启发式判断（源码线索/认证猜测/配额/优先级）只能是软约束，证据不足 fail-open。
- 模型负责策略与方向；Python 负责 payload 字节、差异统计、协议/编码、证据记录。
- 不重写为 Pi/IOA；沿用现有三图、Campaign、活动流、scope 和 Python/FastAPI 栈。

## 已落地

| 项 | 适配性 | 落地 |
|---|---|---|
| 1. source-first 假门禁 | 高（真实负向回归） | checklist 为空 fail-open；通用模板去掉“源码”触发词；20aaec2 |
| 2. 硬门禁审计 | 高 | **新增 gate_registry + /api/gates**；hard/soft 分类；source-first fail-open、auth 有效会话、oracle 命令映射/随机噪声门禁 |
| 3. auth_gate 有效会话 | 高 | 200 登录页/门禁正文纳入失败；business 路径 gate 计数；无效 credential 持久化 `session_valid=false` |
| 4. goal flag 文案 | 高 | goal 提示/目标/交付文案去除 flag；旧 flag 逻辑仅保留内部兼容 |
| 5. 工具收敛 | 高 | `T_WORKER_CORE` 常驻 12（+2 trace）+ `web_search/web_fetch`；专用工具仍由 profile/TOOL_HINTS/roles 按需放行 |
| 6. 上下文压缩 | 高 | 新增 `context_checkpoint.py`，Planner 强制保留 scope/auth/finding/卡点/未确认副作用/replay；旧 activity 丢弃 |
| 7. telemetry | 高 | 增 `tokens_per_round / prompt_p95 / llm_latency_avg / source_first_blocks / stale_credentials` |
| 8. 公开情报 | 高 | `web_search/web_fetch` 进核心；**已在 webtools 自动缓存、返回来源引用/CVE/版本**；`intel_pipeline.py` + `skills/public-intel` |
| 9. payload artifact | 高 | `payload_artifacts.py` + **worker 专用 `payload_build` 工具**（自动落盘/校验）；`skills/payload-artifacts` |
| 10. 分层模型 | 中高 | `model_escalation.py` + **runner 运行时按证据自动切 strong worker**（仅单 intent，不全局切）；skill |
| 11. Oracle 防误报 | 高 | `oracle_quality.py` **已接入 verify_http + verify_finding**，登录门禁/随机 token 直接降级 unknown 不写 verified |
| 12. 不可变事件/锚点 | 中（已有） | 复用现有 append-only/三图/证据图/锚点；telemetry 新增 `anchor_coverage`；不重复造事件系统 |
| 13. 跨任务经验/负向证据 | 中（已有） | 新增 **verified-only `experience_gate`**：无 verified/impact finding 时 worker 不得写经验；负向证据仍走独立通道 |
| 14. 真实 Web/API 评测 | 中 | `realweb_eval.py` 指标 + **`qsight/bench/realweb_runner.py` 创建任务/等待/telemetry/report runner**；不跑 CTF |

## 未强改的边界

- 不做 Pi/TypeScript 迁移、不引入 Firecracker/Jailer。
- 不自动把所有角色切强模型；只提供证据触发建议与 skill。
- 不把 oracle_lab 做成新硬门禁；避免再出现“启发式卡死”。
- 不声称上述模块已在任务中验证；只完成静态落地与适配审查。

## Phase 2/3 接线补充（a69cff0）

- webtools 自动缓存公开情报 + 来源引用/CVE/版本。
- `payload_build` 已进入 toolkit SPECS 与 worker hint-only 工具池。
- runner 单 intent 证据升级 strong；`model_tier` 与 `escalated_reason` 写入 worker ctx。
- `oracle_quality` 接入 verify_http 与 verify_finding。
- `experience_gate` 接入 worker `record_experience`。
- telemetry 增加 anchor coverage。
