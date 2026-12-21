# docs/227 · "目标没完成就 goals_proven"：Goal 语义把"取得权限"判成 surface 被"18 个活入口"证明

> 数据：任务 `t_1a274cbae8c`（"德莎"），**13:43:55 → 13:50:20，6.5 分钟结束**，`terminal_reason=goals_proven`。
> 用户目标：`获取服务器权限或者web权限！`，findings 两条 medium（用户名枚举 / fastjson 版本泄露）。

---

## 1. 事实链（为什么 6 分钟就"完成"）

| 目标 | 判定 kind | 实际用它证明的证据 | 是否达成 |
|---|---|---|---|
| #91 可达性/指纹 | fingerprint | 指纹事实 | 是 |
| #92 攻击面/入口 | vuln_chain（因含"注入"） | "带真实流量的漏洞 2 条" | 其实也没打到攻击面 |
| #93 利用链 + PoC | vuln_chain | "带真实流量的漏洞 2 条" | 只有中危信息泄露 |
| **#94 取得服务器权限或 web 权限** | **surface**（！） | **"活入口 18 个（2xx/3xx 30 条）"** | **完全没达成** |
| #95 取敏感数据/flag | dump | "已复核/已确认漏洞 2 条" | 只有信息泄露 |

```
13:50:20  目标已证明（证据） | #94 surface：活入口 18 个
13:50:20  目标已证明（证据） | #93 vuln_chain：带真实流量的漏洞 2 条
13:50:20  目标已证明（证据） | #95 dump：已复核/已确认漏洞 2 条
13:50:20  目标 5/5 全部有证据 → 立刻结束本轮，不再派新意图
13:50:20  任务结束 goals_proven
```

**根因**：`engagement.goal_kind()` 的词表里没有任何模式能命中
「取得服务器权限或 web 权限（如可写 shell、可执行命令、可读取敏感文件）」——
`vuln_chain` 认的是"命令执行"不是"可执行命令"、`surface` 认"入口"……一条都没命中，
**落到默认值 `surface`**；而 `evidence_for('surface')` 只要「≥3 个 2xx 入口」——
18 个活入口 → 直接证明"拿到了服务器权限"。**任务于是 6 分钟收口**，31 条意图里没有一条
是在做"拿权限"这件事之后的（#94 被当成做完了）。

---

## 2. 修（已落地）

### 2.1 新增 `access` 目标类型 + 硬证据判据

* `KINDS` 加 `access`；`_KIND_PATTERNS` 里 `access` **排在最前**：
  `(取得…权限|获取…权限|拿到…权限|服务器权限|web 权限|可写 shell|拿 shell|getshell|webshell|
   权限获取|提权|接管|控制服务器|管理员权限|后台权限)`；
* `evidence_for('access')`：**必须是**
  `verify_state='verified'` 的 finding **且**（`severity ∈ critical/high` 或 文本里写明
  `命令执行 / rce / shell / 写文件 / 登录成功 / 管理员 / webshell`）。
  —— 用户名枚举、版本泄露这种 medium 一律**不能**证明"拿到权限"。

### 2.2 默认值从 `surface` 改成 `vuln_chain`

没命中任何模式的目标，落到 `vuln_chain`（要"带流量的 finding"）而不是最松的 `surface`
（≥3 个 2xx）——避免"没看懂目标 → 用活入口数证明"。

### 2.3 模式表重排 + 收窄（顺带修两个误判）

* 实测 #92「识别…攻击面与入口（…参数**注入**点…）」以前因含"注入"被判 `vuln_chain` →
  现在 `surface` 排在 `vuln_chain` 前面（`攻击面|攻击入口|入口清单|(识别|枚举|验证|整理|列出)…入口|…`）；
* `vuln_chain` 去掉宽泛的"复现"二字（"可复现的探测记录"会被误判）。

实测 8 条样例分类结果：

```
"确认 … 可达性、指纹 …"                → fingerprint
"识别两个目标站点的攻击面与入口 …"       → surface
"确认至少一条可复现的利用链并给出 PoC …"  → vuln_chain
"取得服务器权限或 web 权限（可写 shell…）" → access   ← 修前是 surface
"若存在敏感数据 … 取得全部原文"           → dump
"输出最终安全测试结论 …"                 → report
"获取服务器权限或者web权限！"             → access   ← 用户原话，修前也是 surface
```

### 2.4 目标锚定（intake）

分解者给出的 5 条目标里若没有一条属于 `access`，而**用户原目标本身是 access 类**
→ 把原目标原文补成一条 `access` 目标（`goals.append(goal)`），payload.kind = access。
防止"分解跑偏 + 判据松"再次让任务提前收口。

---

## 3. 效果

* `德莎` 那种任务：goal #94 是 `access` → 两条 medium finding 证不了 → **不会 6 分钟收口**，
  继续打（直到真的拿到会话/命令执行/写文件，或预算耗尽）；
* `evidence_for('access')` 的 SQL 里硬编码 `verify_state='verified'` 且 `critical/high` 或拿权文本 →
  测试断言了这一点；
* 之前的 216 旧用例（"确认指纹与路由"→ surface）按新语义更正为 fingerprint。

## 4. 验收

| 指标 | 修前 | 修后 |
|---|---|---|
| "取得服务器权限…" goal 的 kind | surface | **access** |
| 该 goal 被 18 个活入口证明 | 是 | 否（要 verified critical/high 或拿权文本） |
| 默认（无匹配）kind | surface | vuln_chain |
| 用户原目标是 access 但分解没覆盖 | 静默丢失 | 自动补回 access 目标 |
| 测试 | — | `tests/test_generic_227.py`（6 条）+ 216 两条旧断言更新 |
