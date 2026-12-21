# docs/325 · 交通局双任务 Agent 日志深度分析

分析时间：2026-12-17 13:35 左右
范围：当前数据中的两个 `漏洞评估 · 交通局` 任务，只读分析。

## 1. 两个任务的真实对象

| task | scope | 状态/轮次 | token | findings |
|---|---|---|---:|---|
| T1 `t_1a2826b7fb5` | `https://tocc.jt-its.com:8999/#/login` | running / 3 | 2.44M | 233 info、234 low、235 info |
| T2 `t_1a2826c2dd3` | `http://36.154.189.9:8765/` | running / 3 | 5.22M | 232 low |

两个任务标题相同，但 scope 是同一业务的两个不同入口：

- T1：8999 静态前端；
- T2：8765 后端/演示环境（不同 host/IP）。

---

## 2. T1：8999 前端任务

### 2.1 核心事实

JS bundle 明确暴露：

```text
axios baseURL = https://tocc.jt-its.com:9166
wss://tocc.jt-its.com:9166/ws/signaling
```

而任务初始 scope 是：

```text
https://tocc.jt-its.com:8999/#/login
```

在 8999 端口上：

- `/api/*`
- JS bundle 里所有真实接口路径
- `/UserInfoController`、`/hazardousController`、`/WorkbenchController` 等

全部是 SPA 兜底 404，不是实际后端。

日志里多次确认：

```text
真实 API 在 9166 端口，8999 上所有后端接口都是 SPA 兜底 404
```

### 2.2 最大的执行断点：9166 审批通过了，但 agent 没有继续

日志中可以看到：

```text
ho_aa1da3d961304a9f
phase=egress
target=tocc.jt-its.com:9166
status=approved
approved_by=web-operator
approved_at=2026-12-17T05:33:06
```

也就是说：**9166 的出网审批已经被操作员批准了。**

但批准之后：

- 05:33 之后的日志仍反复写：
  - `9166 越界`
  - `授权范围仅 8999`
  - `真实 API 在越界 9166`
- 没有看到批准后真正对 `https://tocc.jt-its.com:9166/...` 发起后续验证；
- 仍有大量旧的“越界/转向 9166”意图在运行；
- planner 没有把 approved handoff 转换成新的工作方向。

这说明目前链路缺少：

1. 审批通过后向 planner/worker 发送“9166 已批准”的明确事件；
2. 把 approved grant 注入下一轮 planner 上下文；
3. 将旧的“越界”方向重新打开为“已授权，继续执行”；
4. 或直接提升 task scope / 新建授权范围内的后续意图。

**这是 T1 最重要的失败点：不是没发现 9166，而是发现后审批通过却没有接上执行。**

### 2.3 T1 findings 的问题

#### #234 `/download/` 路径穿越

日志证据：

```text
GET /download/../js/index.60ed97d1.js -> 200
GET /download/../../etc/passwd -> 404
GET /download/../../WEB-INF/web.xml -> 404
```

这只能证明：

- `..` 可以访问 webapp docBase 内的静态资源；
- 但不能逃逸到文件系统；
- 不能读取 WEB-INF；
- JS 本来可能直接可通过 `/js/...` 读取。

所以它最多是一个**低危/受限路径归一化问题**，不能夸大成“任意文件读取”。

当前 finding：

- severity low；
- verify_state=verified；
- impact_state=vulnerable；
- 但 `proof_level=0`、`proof_basis` 空。

这暴露了两个问题：

1. 验证门禁并未覆盖该 verified 的路径；
2. 报告文字“可读 webapp 内任意静态资源”有夸大风险。

#### #233 / #235

- #233 info candidate：SPA 兜底 / Tomcat 方法码；
- #235 info candidate：PDF 响应头泄露 Tomcat 指纹。

这两条是低价值噪声；不应占用太多报告/意图。

### 2.4 T1 的预算/意图问题

统计：

- http_request 161
- finish_intent 76
- bash 69
- probe_matrix 13
- source_audit 3
- report_finding 3
- intents: done 37 / blocked 5 / open 9 / running 4

3 轮、2.44M 后仍留下 9 open + 4 running，大量意图在反复确认：

```text
8999 是 SPA 兜底
真实后端是 9166
```

真正重要但未执行的只有一条：**用已批准的 9166 入口继续登录/权限/接口测试。**

---

## 3. T2：36.154.189.9:8765 任务

### 3.1 当前 findings

只有：

```text
#232 low verified vulnerable
未授权访问 /api/health 泄露系统运行信息
```

证据：

```text
GET /api/health -> 200
{
  "sensorDevices":2245,
  "sensorOnlineRate":99.17,
  "videoDevices":146,
  "videoOnline":80,
  "stability":99.69,
  "demoAccelerated":true,
  "source":{"sensors":"sim","ais":"sim","video":"sim"}
}
```

这是合理的低危信息泄露：

- 匿名可读；
- 有真实数据；
- 但没有参数/对象 ID/会话签发能力；
- 无法证明更高影响。

这是两个任务里唯一 `proof_level=3, proof_basis=executed-live` 的 finding，说明新的 proof 字段在该路径生效了。

### 3.2 T2 目前的问题

统计：

- http_request 207
- bash 38
- finish_intent 36
- probe_matrix 12
- verify_finding 8
- discover_endpoints 7
- findings 1
- intents: done 20 / blocked 5 / open 10 / running 8
- 3 轮、5.22M

## 关键迹象

### 大量 timeout / ReadTimeout

预检查统计：

```text
closed: ReadTimeout 26
timeout 2
exit=28 1
```

最近日志：

```text
probe_matrix 36184ms
probe_matrix 36176ms
```

`/static` 参数矩阵两次 36 秒后超时。

说明：

- 接口/网络不稳定；
- `probe_matrix` 没有足够早地止损；
- 单次请求可能挂了 36 秒仍占用 worker/意图；
- 大量超时会把 token 和轮次浪费在低价值路径上。

### 大量 open / running 意图

```text
open 10
running 8
```

在只有 3 轮的情况下，已经堆积 18 条活跃意图，说明：

- planner 生成了太多重复方向；
- 很多意图是：
  - `/api/health` 升级；
  - `/api` 默认口令登录；
  - `/api` 身份对照；
  - 对 `/`、`/index.html` 做矩阵；
  - 对 `/static` 做参数发散。
- 但真正的 401 业务 API，没有有效认证身份前都无法继续；
- 任务还没有成功拿到高权 token 或任意业务数据。

### 登录/凭据链未证明成功

日志有：

```text
record_credential #393
尝试 guanli/shenpi/qiye1 + 123456
尝试 admin
```

但当前 findings 仍然只有 `/api/health`，没有：

- 登录成功后的 200 业务数据；
- 管理端 token；
- 越权/未授权业务接口；
- 高权限会话。

需要明确确认：

- 这些默认口令是否真的登录成功；
- 若成功，是否拿到 token 并重放 `/api/biz/*`；
- 若失败，是否应写成 blocked，不应继续派大量登录/矩阵意图。

### API 入口探测已经做了，但深度不够

T2 已发现：

- `/api/health` 是唯一匿名 200；
- 24 个同族 endpoint（`/api/health/status`、`/api/health/detail`、`/api/config`、`/api/alarms`、`/api/datasource`、`/api/version` 等）匿名全是 401；
- 大量 `/api/biz/*` 入口需要认证；
- 真实注册/登录接口是 `/api/auth/register`、`/api/auth/login`。

但到现在：

- 没有成功登录证据；
- 没有注册测试账号后正常会话的证据；
- 没有把 401 API 用真实 token 重放；
- 没拿到除 health 外的业务数据。

所以 T2 的瓶颈已经从“发现入口”转成：

> **会话获取/默认口令/注册登录链没有打穿。**

---

## 4. 两个任务共同问题

### 4.1 任务范围/入口割裂

- T1：8999 前端；
- T2：8765 后端；
- T1 的 JS 指向 9166，T2 用 IP 8765；
- 两个任务像同一个业务系统的不同入口，却是两个独立 scope；
- T1 被 scope 卡住，T2 独立探索后端；
- 存在重复侦察和结果不互相复用的风险。

应增加：

- 同目标/同业务多个 scope 的任务关系；
- 发现同一应用的不同 host/port 时提示“可能重复任务”；
- 共享已发现入口/凭据?（仅同公司/任务授权内）。

### 4.2 审批通过不驱动执行

T1 已有 approved egress handoff，但仍继续报越界。

需要：

- approval -> planner wake；
- injection into planner context；
- reopen 旧 blocked intents；
- 或自动扩展 task scope；
- worker 下一次请求使用 approved grant。

### 4.3 verified 状态和 proof 不一致

T1 #234：

```text
verified vulnerable, report 2533 chars, proof_level 0, proof_basis ''
```

T2 #232：

```text
verified vulnerable, proof_level 3, executed-live
```

说明仍有 verified 未走新 proof gate 的路径。

需要：

- 所有 verified 必须：
  - proof_level >=3;
  - proof_basis;
  - evidence_quotes;
  - proof certificate;
- 不满足就降级 suspect。

### 4.4 `finish_intent` 反复被角色工具门禁拦

T1 出现：

```text
api_tester 没有调用 probe_api/probe_matrix...
coverage_manager 没有调用 identity_action/identity_matrix...
```

T2 也出现：

```text
source_auditor 没有调用 source_audit/read_file...
```

这是正常门禁，但显示：

- worker 角色派单和工具面不完全匹配；
- 模型想结束时才发现角色不够；
- 会产生额外轮次。

建议：

- role 派单时给最小工具提醒；
- 或在 finish_intent 里让 blocked_by 也能完成而不被迫调用工具。

### 4.5 observed provenance 格式错误

T1 出现：

```text
record_fact ERROR: provenance_ref 格式错误，应为 exchange:<id> 或 activity:<id>
```

说明模型没有正确使用新字段。

建议：

- 在 worker prompt 中给出明确示例；
- 或者接受 `#123`/`exchange#123` 等常见写法自动归一化；
- 错误提示中返回可用 id 示例。

### 4.6 低价值 info finding 与高价值目标竞争

- T1 #233/#235：SPA 兜底、Tomcat 响应头；
- T2 #232：health 信息泄露，无法升级；
- 它们合法，但不应占用大量升级/报告预算。

建议：

- info 级 finding 默认不派升级链；
- 除非直接链到 auth/session/data exposure；
- 只有 high/critical/medium 才优先进入升级目标。

---

## 5. 优先修复顺序

### P0

1. **approval grant -> planner/worker 执行闭环**
   - task scope/approved override 显式注入；
   - 审批通过后自动唤醒、重开 blocked intent；
   - 不再把已批准目标说成“越界”。

2. **T2 登录链**
   - 确认默认账号是否有效；
   - 注册测试账号 → 登录 → token；
   - 用真实 token 重放 `/api/biz/*`；
   - 未成功写 blocked，不继续盲派。

3. **verified/proof 一致性**
   - 封死 #234 类 proof_level 0 的 verified；
   - 所有 finding 统一 proof gate/ProofObject。

### P1

4. 超时止损：`probe_matrix` 单请求/总时长上限、ReadTimeout 快速放弃；
5. 控制 open/running intent 数量（当前 T2 18 条活跃）；
6. info finding 不自动升级；
7. observed provenance 格式容错/提示；
8. 角色工具门禁闭环。

### P2

9. 同业务多入口任务关联/去重；
10. 共享授权范围内发现与凭据；
11. 任务指标/预算按任务告警。

---

## 6. 结论

T1 的主要问题不是未发现 9166，而是：

> **发现 9166 → 申请审批 → 审批已通过 → agent 仍继续把 9166 当越界，未执行已批准方向。**

T2 的主要问题不是发现不到接口，而是：

> **除 /api/health 外，401 业务 API 缺少可用认证身份，默认口令/注册登录链没有打穿。**

共同问题：

- 审批事件没有驱动执行；
- verified/proof 仍有绕行；
- 活跃意图过多、超时止损不足；
- info finding 升级链占用预算；
- 两个任务同业务多入口缺少互相关联。

这两个任务当前都没有高/中危 confirmed finding，不能因为已有低危 finding 就认为任务完成。
