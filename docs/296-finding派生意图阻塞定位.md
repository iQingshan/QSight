# docs/296 · finding 派生意图为何没有继续深入（#152 JWT 案例）

任务：`t_1a27cd479f1`（漏洞评估 · 颖投信息）
对象：finding #152 `mio2b /api/platform/customer/trial 匿名签发有效 JWT 会话`

## 1. 结论：意图不是没生成，而是被三层机制挡住

### 第一层：同族 guard 误杀 finding 派生意图

#152 在 04:38 落库后，系统确实派生过：

- #17224：用漏洞 #152 证明影响
- #17244：目标链 g_aa59d985721b（finding #152）
- #17297：目标链 g_aa59d985721b（finding #152）
- #17299：升级验证：finding #152
- 以及 #17218/#17219/#17221 等使用 JWT 的验证意图

但它们被 `planner_context._intent_gate_impl` 规则 2 拦住：

> 同族已派 42/43 条：`/api/platform`

于是出现：
- finding 已 verified/impact，但后续高价值意图全部 `blocked`；
- token 已经在 finding 里，但没有后续合法链路被放行。

修复：
- finding/目标链/升级验证/凭据利用/会话获取等意图不再受同族上限误杀；
- 仍保留普通猜测路径的同族限制；
- 增加回归测试 `test_finding_derived_intents_bypass_same_family_cap`。

### 第二层：delivery Goal 没有排在 dispatch 队首

finding #152 的 goal 在 impact 后关闭；系统新建了：

```text
delivery g_48eb01656a35 priority=70
```

但 `dispatch_goal_intents` 之前按事件顺序遍历 open goals，并且 `limit=1`。
当时顺序是：

- finding #149 priority 55
- candidate #153 priority 55
- delivery g_48... priority 70（排在最后）

于是 `limit=1` 永远先派 finding #149，delivery 一直轮不到。

修复：
- `dispatch_goal_intents` 按
  `delivery/flag → finding → candidate → objective`
  排序；
- delivery 抽取用 verified + impact-proven finding 的专用 script；
- 派单 payload priority：delivery=90、finding=75、candidate=55；
- 增加回归测试 `test_delivery_goal_is_dispatched_before_finding_and_candidate`。

### 第三层：意图配额 120 已耗尽

当时任务已有 120 条意图，黑板书多次记录：

`意图配额用尽：已投 120 条意图，低优方向暂停入库（取数据/提交/复核不受限）`

这导致：
- 低优先级背景探索不再入库；
- 但 finding/目标链的直接意图本身不受 publish 配额限制，所以真正卡死的是前两层。

修复：
- `INTENT_QUOTA` 从 120 提升到 240；
- 高优（>=70）仍不受配额限制；
- 保留 loop breaker 防无限循环。

### 第四层（已修）：token 没有变成会话复用

finding #152 evidence 里的 JWT 已经存在，但凭据表原先只有账号密码。
后续 GET 没有自动带 Authorization，所以看起来“token 拿了没用”。

修复：
- `sessions.adopt_finding_identity` 从 verified finding evidence 提取 token/cookie；
- 已登记 credential #284（endpoint=mio2b.miotech.com）；
- `http_request` 自动带 Authorization；
- 任务处于只读安全模式，只允许 GET/HEAD/OPTIONS，禁止后续删改。

## 2. 当前运行态

- task: running；
- 已有新的 finding-derived 意图：
  - #17319 running：用漏洞 #152 证明影响；
  - #17320 open：目标链 g_48eb01656a35（finding #152，delivery）；
  - #17317/#17325/#17326/#17327 等 open；
- credential #284 已可用；
- 只读模式生效，后续没有目标删改请求。

## 3. 为什么“优先级高”没有生效

前序代码确实设置了：

- 升级验证 priority=80；
- 同模式横向 priority=81；
- delivery goal priority=70。

但优先级被写到 payload 时，intent gate 已经按 summary 完成同族判断；并且
delivery 队列按事件顺序、`limit=1` 派发，priority 没有参与 dispatch 顺序。
因此“高优先级”只停留在 metadata，没有进入调度排序。本次把优先级与
dispatch 顺序都接入实际控制流。
