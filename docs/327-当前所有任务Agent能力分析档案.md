# docs/327 · 当前所有任务 Agent 能力分析档案

时间：2026-12-17 15:39 左右
范围：当前数据库中的 4 个任务（只读分析）。

## 0. 总览

| 任务 | 目标 | 状态 | 轮次 | Token | 主要 findings |
|---|---|---|---:|---:|---|
| T1 `t_1a2826c2dd3` | 交通局 8765 | stopped / user_stop | 5 | 12.89M | #232 low verified/vulnerable；#236 high verified/suspected；#237 info candidate；#238 high verified/vulnerable |
| T2 `t_1a282b49ba3` | 交通局 8999 | done / goals_proven | 6 | 9.05M | #239 low verified/suspected；#240 low verified/suspected |
| T3 `t_1a282c256d5` | 多读信息综合服务后台 | done / goals_proven | 3 | 3.35M | #241 medium candidate/suspected |
| T4 `t_1a282e92d30` | haijun.hfshz.com | stopped / user_stop | 1 | 0.02M | #242 info candidate/fixed |

总 findings：8。

观察：

- 4 个任务没有一条 `impact-proven`；
- 最高只有 T1 的两条 high（同一弱口令根因重复）；
- T2/T3 已经 `goals_proven`，但只有 low / candidate；
- T4 只跑了 1 轮、0.02M 就停止，样本不足；
- T1 单任务 108 次 ReadTimeout。

---

## 1. T1 · 交通局 8765 · 弱口令/AI 认证链

### 1.1 调用规模

```text
http_request 458
bash 102
finish_intent 98
verify_finding 26
probe_matrix 23
report_finding 10
discover_endpoints 9
port_scan 7
identity_action 7
verify_http 6
probe_format 3
identity_matrix 2
harvest_frontend 2
tcp_probe 1
grep_file 1
```

意图：

```text
done 59 / blocked 6 / expired 3 / paused 7
```

错误：

```text
ReadTimeout 108
ConnectError 15
need_finding 11
need_finding_diff 3
timeout 2
exit=2 2
exit=1 2
exit=28 1
egress_approval:port_not_allowed 3
```

### 1.2 做对的能力

- 能从 `app.js` 源码注释发现：
  ```text
  admin / admin123456
  ```
- 能正确拼登录：
  ```text
  POST /api/auth/login
  {"loginName":"admin","password":"admin123456","portal":"gov"}
  → 200
  sys_admin
  token
  ```
- 能识别真实业务认证 API，如 `/api/config`、`/api/biz/*`、`/api/datasource`；
- 能把 #232 `/api/health` 做成 `proof_level=3 / executed-live`；
- 能把 #236 从 suspect 推进到 `verified`（proof_level=3）。

### 1.3 仍不够强的地方

#### 1.3.1 弱口令 finding 重复

```text
#236 high
前端 app.js 源码注释泄露种子管理员账号 admin/admin123456...

#238 high
前端 app.js 源码注释泄露种子管理员账号 admin/admin123456，可登录获取 sys_admin 系统管理员会话
```

同一根因、同一账号、同一凭据，却被创建成两条 high finding：

- #236：verified / suspected；
- #238：verified / vulnerable。

说明 finding 合并/去重仍不足；报告长度也重复（2637 / 6893）。

#### 1.3.2 认证后影响没打穿

虽然 admin 登录成功，但：

- 没有一条 `impact-proven`；
- 没有真实 `/api/config`、`/api/biz/*` 业务数据证据；
- #238 只是 `vulnerable`，不是 `impact-proven`；
- #236 仍是 `suspected`。

能力短板：**发现弱口令成功，但“有效 token → 认证后业务数据”的闭环还不够稳定。**

#### 1.3.3 工具可靠性

```text
http_request 458
ReadTimeout 108
ConnectError 15
```

这是本任务最明显的能力瓶颈之一：HTTP 工具层大量超时，而此前日志已经出现“Python TCP 直连成功但 http_request 超时”的情况。即使本轮的 token/fallback 修复已经落地，这组历史日志说明：

- 目标/网络不稳定时，工具层不能可靠完成认证后请求；
- 需要把“工具超时”与“目标不可达”严格区分；
- 应允许有证据的 raw HTTP/session fallback。

#### 1.3.4 token 生命周期/凭据版本

历史日志显示：

- admin 登录成功拿到旧 token；
- token 过期后 401；
- 旧 credential #393 与新 token #398 并存；
- 401 一度被当作权限失败。

虽然本轮已经实现 `credential_lifecycle`（同 credential 更新、expiry、401 自动重登），但当前 T1 的最终 finding 仍然没有升级成 `impact-proven`，说明**新生命周期逻辑尚未在真实实战中形成成功案例闭环**。

### 1.4 T1 agent 能力评分

| 能力 | 分数 |
|---|---:|
| 源码/前端线索发现 | 88 |
| 默认凭据发现和登录 | 84 |
| 认证后利用/业务影响 | 45 |
| 证据/Proof 状态 | 65 |
| 工具稳定性/超时处理 | 40 |
| 预算/意图管理 | 58 |
| finding 合并/去重 | 45 |
| **综合** | **62 / 100** |

---

## 2. T2 · 交通局 8999 · 前端/密钥暴露

### 2.1 统计

```text
http_request 188
bash 140
finish_intent 110
grep_file 14
probe_matrix 11
verify_finding 8
verify_http 7
source_audit 4
report_finding 4
discover_endpoints 4
probe_format 3
harvest_frontend 3
record_fact 2
```

意图：

```text
done 62 / blocked 4 / expired 2 / paused 4
```

错误：

```text
no_hit 9
exit=2 4
egress_approval:out_of_scope 4
egress_approval:port_not_allowed 1
need_finding 2
```

### 2.2 做对的能力

- JS/前端 bundle 分析很好；
- 能从 bundle 与 index.html 提取高德 web 服务 key / securityJsCode；
- 能识别同根因：
  - #239 bundle key；
  - #240 index.html key；
- verify_state=verified，proof_level=3，executed-live。

### 2.3 主要问题

#### 2.3.1 同根因 low 重复

```text
#239 low
前端 bundle 泄露高德 web 服务 key

#240 low
前端 index.html 首页泄露高德 web 服务 key 与 securityJsCode（横向同根因）
```

内容高度重叠，应该合并为一个 finding + 两个受影响位置，而不是两个 finding/goal。

#### 2.3.2 done 但只有 low

任务 `goals_proven`、done，但：

- 只有两个 low；
- 没有 medium/high；
- 没有认证/业务利用；
- 没有 API 后端验证（8999 只是静态前端）。

完成门禁把“覆盖了前端入口并写了报告”当作 done，但没有明确记录：

```text
未发现高/中危；
已知真实后端在 9166，8999 范围内无后端；
后续依赖 9166 授权。
```

这会带来“任务完成了，但实际上只发现了 key 泄露”的误读。

#### 2.3.3 源码/前端能力强，但深度验证弱

- `bash 140` / `grep_file 14` / source_audit 4；
- 大量精力在 bundle；
- 没有用 key 进一步验证可调用的高德服务/配额/敏感能力（是否在授权范围另说）；
- 没有把“key 暴露”区分为：
  - 公开可调用的 web 服务 key；
  - 需要 securityJsCode 的高德 JS API key；
  - 实际可滥用影响/风险级别。

### 2.4 T2 agent 能力评分

| 能力 | 分数 |
|---|---:|
| 前端 bundle/JS 发现 | 88 |
| API 入口发现 | 65 |
| 认证/业务利用 | 25 |
| 证据/Proof | 62 |
| 工具效率（bash 140） | 55 |
| 完成判断 | 45 |
| finding 去重 | 40 |
| **综合** | **58 / 100** |

---

## 3. T3 · 多读信息综合服务后台

### 3.1 统计

```text
http_request 173
finish_intent 57
probe_matrix 15
source_audit 12
bash 10
verify_http 4
report_finding 4
waf_mutate 2
probe_many 2
goal_list 2
diff_responses 2
verify_finding 1
identity_matrix 1
discover_endpoints 1
```

意图：

```text
done 26 / blocked 1 / expired 2 / paused 6
```

错误：

```text
need_finding 9
egress:port_not_allowed 6
need_state_fields 1
need_finding_diff 1
```

### 3.2 findings

```text
#241 medium candidate suspected open
用户枚举：/resource-web/userManagement/getCode
已注册手机号 → code=0 获取验证码成功
未注册手机号 → code=-1 请检查号码是否存在用户
```

有 verifier 证据：

- 正对照：已注册手机号返回“已获取过验证码”；
- 负对照：未注册手机号返回“号码不存在”。

但最终状态：

```text
verify_state=candidate
impact_state=suspected
```

### 3.3 主要问题

#### 3.3.1 medium candidate 却 done

任务结束：

```text
goals_proven
6/6 目标有证据
```

但唯一 finding 是：

```text
medium candidate
```

按之前设计，assessment 的 candidate-only 不应该 done；至少需要：

- verify_state 进入 verified；
- 有清晰报告；
- 或明确写“candidate 未验证，属于缺口”而不是 goal proven。

这里有：

- `verify_finding 1`；
- `report_finding 4`；
- `verify_state` 仍 candidate；
- 说明 verification gate 和 completion gate 仍存在口径不一致。

#### 3.3.2 用户枚举 finding 后续利用不足

已证明：

- 已注册/未注册手机号可以区分；
- 但只停在用户枚举。

没有继续：

- 枚举出更多有效用户；
- 看是否可配短信轰炸/验证码绕过；
- 测限频；
- 看是否能从手机号/userId 进一步越权。

属于“中等价值 finding 到利用链”断档。

#### 3.3.3 源码审计多但未转化为影响

```text
source_audit 12
probe_matrix 15
http_request 173
```

但 findings 只有一个。说明：

- 源码审计发现没有充分转成可验证 vuln；
- 或候选被 WAF/输入过滤；
- 需要区分“代码可疑”与“运行时可证明”。

### 3.4 T3 agent 能力评分

| 能力 | 分数 |
|---|---:|
| 接口/参数发现 | 78 |
| 源码审计 | 70 |
| 验证/反事实能力 | 62 |
| 用户枚举/业务逻辑 | 55 |
| completion/proof 一致性 | 35 |
| 工具/预算效率 | 58 |
| **综合** | **56 / 100** |

---

## 4. T4 · haijun.hfshz.com · 早停样本

### 4.1 统计

```text
http_request 80
finish_intent 31
bash 22
discover_endpoints 6
tcp_probe 4
diff_responses 4
probe_matrix 3
verify_sqli 2
verify_http 1
source_audit 1
report_finding 1
port_scan 1
goal_list 1
decode_blob 1
```

```text
status stopped / user_stop
rounds 1
token 0.02M
finding #242 info candidate fixed
```

### 4.2 日志结论

- 识别了 IIS 8.5 详细错误页；
- 有混淆 JS 壳，真实内容在客户端 JS 执行后拉取；
- 最后一条日志建议：

```text
用 playwright 执行 JS 壳
观察真实内容端点是否反射 itemid/KeyWord 未编码
判断真实 SQLi/XSS
```

- 但任务被 `user_stop`，只跑了 1 轮，0.02M；
- 唯一 finding #242 是 info candidate，并处于 fixed；
- 没有达到 high/medium。

### 4.3 能力解读

这个任务不能作为能力成功/失败的主要样本：

- 用户停止；
- 时间很短；
- 还没有进入 Playwright/JS 壳后的真实端点验证。

但它暴露一个未来方向：

> 混淆 JS 壳内容页面，需要真实浏览器执行后才能测真实参数/SQLi/XSS；  
> HTTP-only 发现阶段可能被 JS 壳挡住。

### 4.4 T4 agent 能力评分

样本不足，仅记为：

```text
有效性：样本不足
观察分：20 / 100（只代表未完成任务，不代表模型能力上限）
```

---

## 5. 跨任务 Agent 能力总结

### 5.1 强项

| 能力 | 证据 |
|---|---|
| 前端 JS 泄露 | #239/#240 高德 key；#236 admin 注释 |
| 源码/前端线索提取 | app.js 注释、seed credential、bundle key |
| API/入口枚举 | 交通局 8765 多接口；多读 getCode |
| 失败知止 | 多读意识到 WAF；交通局记录 SPA 兜底 |
| 证据字段 | #232 proof3、#236/#238 proof3、#239/#240 proof3 |
| 多工具协作 | http/identity/verify/probe_matrix/report/exploit 搜索 |

### 5.2 短板

| 能力 | 当前表现 |
|---|---|
| 认证后利用 | 弱口令登录成功，但无 authenticated business data；无 impact-proven |
| token/credential 生命周期 | 旧 token/过期 token 导致 401；本轮修复后还缺真实成功案例 |
| 超时处理 | T1 108 ReadTimeout；HTTP 不稳定 |
| finding 去重 | T1 high重复；T2 low重复 |
| 完成门禁 | T3 medium candidate done；T2 low-only done |
| 高价值 finding 升级 | 多读用户枚举只停 candidate；T1 弱口令未升级 |
| 混淆 JS/真实浏览器 | T4 被 JS 壳阻塞，提示需要 Playwright |
| 成本/意图 | T1/T2 高 token；T2 bash 140；大量 paused/open |
| 多入口协同 | 8999/8765/9166 同一业务多入口，任务之间不共享结论 |

---

## 6. 从 Agent 能力角度的分级

| 能力层级 | 当前判断 | 分数 |
|---|---|---:|
| L1 发现与侦察 | 强 | 82 |
| L2 源码/前端/凭据线索 | 强 | 84 |
| L3 API/接口验证 | 中 | 68 |
| L4 认证后利用与影响证明 | 弱 | 48 |
| L5 业务逻辑/参数矩阵 | 中偏弱 | 58 |
| L6 证据/Proof/反事实 | 中 | 72 |
| L7 finding 去重/生命周期 | 弱 | 45 |
| L8 完成判断/目标收口 | 弱 | 52 |
| L9 工具/超时/恢复 | 中偏弱 | 55 |
| L10 审批/越界/多入口协同 | 中 | 62 |
| **样本综合** | **中上，能发现但不能稳定打穿** | **64 / 100** |

注意：这个 64 是**当前 4 个任务的样本能力分**，不是平台总能力分；平台上轮综合估分约 85–90。

---

## 7. 最高优先级优化

### P0

1. **weak-password/credential → authenticated business impact 闭环**
   - 自动同 credential 更新 token；
   - 过期/401 自动重登；
   - 登录后立即请求 `/api/config`、`/api/biz/*`、`/api/datasource`；
   - 没有业务数据不能 impact-proven。

2. **finding 去重/合并**
   - T1 #236/#238 同根因必须合并；
   - T2 #239/#240 同根因必须合并；
   - 同根因多 endpoint 只增加影响范围/引用，不新增重复 report。

3. **completion gate 严格化**
   - medium/high candidate 不能 goals_proven；
   - done 必须明确：
     - 已验证 finding；
     - 或“未发现高/中危”的完整覆盖声明；
   - T3 当前 medium candidate done 是误判风险。

4. **timeout fallback 真实生效验证**
   - T1 108 ReadTimeout 必须证明新 fallback 在实际任务中可用；
   - 不是只跑单元测试。

5. **T4 JS 壳真实浏览器验证**
   - 用 Playwright 执行混淆 JS 后再测真实内容端点；
   - 这是能力从 HTTP-only 到浏览器态的关键。

### P1

6. 高价值 finding 升级链：
   - weak password → login → business API → new token/session → impact；
   - user enumeration → 限频/短信轰炸/账号接管。
7. 成本/意图控制：T1/T2 高 token，paused/open 偏多；
8. 多个相同业务入口共享 findings/credentials/approval；
9. purpose-specific evidence：low key/ info 不占高价值升级预算；
10. 任务样本状态：T4 用户停止的 20 分应标为“样本不足”，不参与总体能力评估。

---

## 8. 结论

当前 4 个任务反映出的 Agent 能力画像是：

> **发现强、源码/前端强、凭据线索强；认证后影响证明弱、finding 去重弱、完成门禁不够严格、工具超时稳定性仍不足。**

最典型的三条：

1. T1：
   - 找到 admin/admin123456 并拿到 sys_admin；
   - 但没有 authenticated business data，`impact-proven = 0`；
   - 还有两条 high 重复 finding。
2. T2：
   - 找到高德 key，low verified；
   - 任务 done，但没有 medium/high；
   - 两个 low 重复 finding。
3. T3：
   - 找到 medium 用户枚举 candidate；
   - 任务却 goals_proven done；
   - 没有把 medium 升级到 verified/impact。

所以当前 Agent 的能力上限不是“看不见线索”，而是：

> **看到线索后，如何稳定转换为“已认证数据/业务影响/可审计已验证 finding”的最后一公里仍然不足。**
