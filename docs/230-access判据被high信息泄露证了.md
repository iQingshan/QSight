# docs/230 · "权限获取 · smartlink" 又是 6 分钟收口：`access` 判据被一条 high 信息泄露证了

> 数据：`t_1a274ea90dd`（权限获取 · smartlink.tesa.cn），14:17:39 → 14:23:19（**5 分 40 秒**），
> `terminal_reason=goals_proven`；findings 1 条；intents 19；exchanges 119。

---

## 1. 现场

```
goals: #8 fingerprint proven · #9 surface proven · #10 vuln_chain proven
       #11 access  proven   ← 5 分钟就被证明
       #12 report  proven
activity:
  14:23:19 目标已证明（证据）| #11 access：权限类硬证据（已复核的 critical/high 或写明拿权）1 条
  14:23:19 目标 5/5 全部有证据 → 立刻结束本轮
  14:23:19 任务结束 goals_proven
```

那条"硬证据"是 finding #1：

```
[high/verified] JeecgBoot /jeecgboot/sys/getEncryptedString 未授权泄露 AES 加密密钥（key/iv 硬编码）
```

——**信息泄露**，没有登录成功、没有命令执行、没有拿到会话。它把
「取得服务器权限或 Web 应用权限」证明成了真。

## 2. 两个判据漏洞

### 2.1 `evidence_for('access')` 里留了 severity 捷径

上一版（docs/227）写的是：

```sql
verify_state='verified' AND ( lower(severity) IN ('critical','high')
   OR 文本 LIKE '%命令执行%' OR ... )
```

→ 任何 high 都算 access。**修**：去掉 severity 捷径，改成**必须**出现"拿权证据词"：

```
命令执行 / 命令回显 / 执行命令 / shell / webshell / rce /
写入文件 / 写文件 / 文件写入 / 上传成功 / 任意文件写 /
登录成功 / 成功登录 / 已登录 / 拿到会话 / 获得会话 / 会话已获取 /
管理员权限 / 管理员身份 / 后台权限 / 后台登录 / 越权访问后台 / token 有效
```

而且必须 `verify_state='verified'`。

### 2.2 自动复测把"200 但关键串不在"判成了 reproduced

`core/retester.py::retest_finding` 的 verdict 只看 `0 < status < 400`；
`needle` 取的是**标题前 40 字**（中文描述，永远不在响应里）→ 复测记录里那行
`(124B, 关键串不在)` 每次都出现，但 verdict 仍然是 `reproduced` → 于是 finding 被
`verify_state='verified'` 回写 → 又被 2.1 的 severity 捷径拿去证明 access。

**修**：
* `needle` 改成从 evidence 里抽"特异性 token"（`[A-Za-z0-9_-]{6,}`，去掉 https/true/false/result 等通用词）；
* verdict 判 `reproduced` 必须 `200<=status<400 **且** （无 token 或 token 在响应里）`；
  200 但关键串不在 → `unknown`（不下结论、不回写 verified）。

## 3. 这次其实有进展（不是"啥都没跑出来"）

* **前缀探测**派了 2 条；evidence 里能看到 worker 已经打到了
  `POST /jeecgboot/api/tesa/user/login {"username":"admin","password":"admin"}`
  → `{"success":false,"message":"用户唯一ID不能为空"}` —— 说明
  `{base}/api/{brand}/` 这条路**已经撞到模块前缀了**（上一轮连 `/jeecgboot/api/*` 都没打过）；
* 但被 6 分钟收口打断：`前缀探测` 刚打到 `/api/tesa/user/login` 就被 `goals_proven` 停了，
  **没有继续枚举该前缀下的子路径**、也没把"拿权限"打完。

（另一条 `权限获取 · visitor.tesa.cn` 仍在 running，goals 2/4：access/dump 还 open。）

## 4. 现在起会发生什么

* smartlink 那种：high 的密钥泄露**不再**证明 access → 任务不会 5 分钟收口，
  会继续打到"登录成功/命令执行/写文件"或预算耗尽；
* 自动复测不再把"200 但关键串不在"标成 verified；
* 前缀探测已经找到 `/jeecgboot/api/tesa/user/login` 这个模块，续跑后能顺着枚举子路径。
