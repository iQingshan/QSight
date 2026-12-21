# docs/320 · Fact observed provenance 落地

时间：2026-12-17 01:00 左右

## 本轮完成

扩展 `record_fact`（没有新增漏洞工具）：

新增可选字段：

- `provenance_ref`：`exchange:<id>` 或 `activity:<id>`
- `observed_quote`：从该真实响应/工具输出逐字复制的 quote

保存规则：

- 引用不存在 → 拒绝记录；
- quote 不在指定响应/输出中 → 拒绝记录；
- 通过时 fact payload 增加：
  - `observed: true`
  - `provenance_ref`
  - `observed_quote`

目的：

- 防止模型把“自己写入工具输入 → 脚本回显 → 再记录”当成真实观察；
- 为后续 verified / capability held 提供 observed 依据。

注意：本轮这是 **可选 provenance 入口**；`record_fact` 默认遗留路径仍未强制，无法宣称 fact input-echo 已全量关闭。

## 测试

- `test_generic_293.py`：27 passed
- 编译通过
- health 200

## 运行

- server PID：13204
- 无 eval keeper / sched_guard

## 还没做

- 强制 `prove_goal` / verified / capability held 必须引用 observed fact；
- coverage frontier；
- retester 端到端隔离；
- trace/evidence handle 深度整合；
- browser/operator takeover；
- task 隔离/egress/target gate/审批。
