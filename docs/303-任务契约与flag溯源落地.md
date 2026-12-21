# docs/303 · 任务契约、单 Planner 与 flag 溯源落地

## 1. 目标

把“通用任务/漏洞评估/TSecBench flag”的成功标准显式化，避免同一条 finding
在不同场景被当成不同完成条件；同时不引入多套独立 planner。

## 2. 任务契约字段

新增 tasks 列：

- `mode`: `general | assessment | flag`
- `success_criteria`: 人类可读完成标准

新增接口字段：

- `CreateTaskRequest.mode / success_criteria`
- `TemplateBody.mode / success_criteria`
- `BUILTIN_TEMPLATES` 增加对应字段

默认：

- 不填：`mode=general`
- TSecBench Arena 自动任务：`mode=flag`，并写入“全部 flag 提交判对”标准
- 漏洞评估模板：`mode=assessment`

## 3. 新增任务页面

`web/components/pages/Tasks.tsx`：

- 模板应用后加载 mode / success_criteria
- 增加任务模式下拉框
- 增加完成标准输入
- 创建任务提交 mode/success_criteria

前端构建产物已重新生成。

## 4. 单 planner + 模式注入

不新增多个 planner。

- `TaskRunner` 把 task mode/success_criteria 注入 `ctx.extra`
- planner/worker 模板根据 `mode` 注入：
  - flag-first
  - assessment
  - general
- planner/worker 仍共享工具、证据、scope、guard、completion 逻辑。

## 5. 完成语义

- `flag` 模式：全部 flag 提交判对才算完成；finding/impact/报告不算。
- `assessment` 模式：按报告门禁评估。
- `general` 模式：按现有通用目标证据收口。

TSecBench 任务由 Arena 的 flag watcher 负责提交，保持现有平台结算。

## 6. 03 类 flag provenance 修复

`core/flags.py::has_provenance` 新增：

- fact / exploration_nodes 中的 summary/detail；
- 任务工作区真实文本文件（限大小/数量）。

解决：

```text
APK 离线解密得到 flag
→ 写入 fact
→ submit_flag 因 no_provenance 拒绝
→ 任务随后停止
```

后续 effective flag 会通过 provenance 校验，允许 submit_flag/arena 补捞提交。

## 7. 已验证

- 相关回归 58 passed
- 新增 `test_flag_provenance_accepts_offline_fact`
- `credential_rule_infer` 仍通过
- 工具面、planner/worker prompt、模板字段编译通过
