---
name: coremail-wmcall-dlp
description: Coremail XT 登录 / wmCall 协议与 Coremail DLP 邮件审批（/dlp/api/detail?mid=）前端取证卡。遇到 mail.* 的 Coremail 登录页、user:passKey、timestamp/signature/accessToken 隐藏字段，或 mailsp.* 的 /dlp/approve 链接与 mid 加密疑点时加载。基于 T5 t_1a28390fb90 存档 JS 逐模块还原；含旧事实误读纠正。
---

# Coremail wmCall 登录与 DLP mid 协议卡

完整证据、模块号、代码片段和未决项见仓库 `docs/329-coremail-wmcall-dlp-protocol.md`。
以下为现场快查；先找当前任务的存档 bundle 核对版本，不要只凭本卡下结论。

## 1. Coremail wmCall 传输

- 页面内联全局：`X.r='/coremail'`、`X.s=<sid>`、`X.S.encKeyQ`（130 hex，`04` 开头 SM2 公钥）。
- 主 bundle 模块 63427：`wmCall(func,data) -> POST`。`user:*`、`user:passKey` **不匹配** `!`/`%` 路由，默认走
  **`/coremail/s/json?sid=<X.s>&func=<func>`**（`:` 为 `%3A`），不是 `/coremail/s?func=...`。
- `sid`、`func` 在 URL query；body 只放调用方 data。data 为对象 → 紧凑 JSON，
  `Content-Type: text/x-json; tz="<timezone>"`；data 缺失 → 空 body + urlencoded。`Accept: text/x-json`。
- 响应按 JSON 解析，`code==='S_OK'` resolve `var`。wmCall 不添加 Authorization/CSRF/signature。
- `!name` → `/coremail/XT/jsp/name.jsp`；`%name` → `/coremail/common/name.jsp`；含 `/`/`?`/`jsp` 原样。
- 存档中没有任何 `/coremail/s/json` 往返；此前任务的 `/coremail/s?func=user:login` 是另一个旧端点，不能互相替代。

## 2. 普通密码登录（不是 wmCall('user:login')）

1. GET 登录页，保存 Cookie 与当前 `X.s`。
2. 点登录先 `wmCall('user:passKey')`（无 data）→ 期望响应 `{key:{q:"04..."}, sid:"..."}`。
3. `#password`（hidden，name=password）= **`doEncrypt(fakePassword明文, key.q)`**，SM2 默认 cipherMode=1，
   输出 **C1||C3||C2 hex**：C1 128 hex（无 `04`）+ C3 64 hex + C2=2×明文字节数 hex。**没有 `#!` 前缀**。
4. `X.s=e.sid`，表单 action 的 sid 替换为新 sid，并在 action 后追加 `#!`+`hashPassword(pwd)`（仅 fragment，HTTP 不发送）。
5. `K.K(uid)` 填隐藏签名/设备字段，然后 jQuery 提交表单：
   **`POST /coremail/common/index_cmxt50.jsp?cus=1&sid=<新sid>`**。
6. 表单字段：`locale, nodetect, destURL, supportLoginDevice, accessToken, timestamp, signature, nonce, device, supportDynamicPwd, supportBind2FA, authorizeDevice, loginType, lookupCallback, uid, password, smsaddr, verifyCode, verifyCellCode, action:login`。
   普通登录保留空的 `action:login=`；`fakePassword` 无 name 不提交。

`user:login` 在保存的 login chunk 里只有短信：`{smsaddr, verifyCode, supportSms:2}` 发码，
`{smsaddr, verifyCellCode, face, locale, returnMainURL:true}` 登录。明文 password 打旧 `/coremail/s` 被报 required，不能推出“需要签名”。

### 不要混淆 hashPassword

- `hashPassword(pwd) = '#!' + doEncrypt(pwd, '04896de2...b8903')`（固定公钥）只放 action `#!` 片段；
  页面重载用固定私钥（模块 9394 `loadPassword`）解密回填 fakePassword。
- 它不是 name=password 的值；不要拿 `#!` 密文当登录口令测试。

## 3. signature / accessToken / timestamp / nonce

- 仅从 localStorage **`Coremail.auth.<uid>`** 读 `{token, secret, expires}`；过期判断
  `Math.ceil(expires/1000) < nowSec`。保存的 bundle 只读不写该键，`nonce` 恒为 `''`。
- `t = Math.ceil(Date.now()/1000)`（秒）。`u=encodeURIComponent`。
- `signature = base64( SHA1_utf8("accessToken="+u(token)+"&timestamp="+u(t)+"&secret="+u(secret)) )`。
  **是 SHA1 原始字节的标准 Base64，不是 HMAC，也不是 hex**。返回 `{accessToken,signature,timestamp}`。
- 只有 `token && secret` 都存在才产生；否则 `accessToken/timestamp/signature` 三字段**都为空串**。
  无该 localStorage 的匿名普通登录本就带空签名。
- 因此“给 user:login 随便填 signature=abc 仍报 uid/password required → 服务端不校验签名”的 oracle **无效**：
  ①正常账密登录不走该旧端点；②签名字段合同上可空。要验签必须用已有 auth token/secret，对比正确/篡改签名。
- 不要把“明文 password 被拒”归因于 signature；真正需要的是 SM2 密文。

device（有 localStorage 时）JSON：`{uuid, imie, friendlyName, model, os, osLanguage, deviceType}`；
`uuid=imie=deviceType.toLowerCase()+model`，Webmail 默认；否则空串。

## 4. DLP /dlp/approve 前端

- API 前缀由 pathname 首段推导：`/dlp/approve/…` → **`/dlp/api`**。
- queries：`mid`（审批链接自带、转发）、`cid`、`uid`（只进 action body）、`repeat`（仅前端文案）。
  mid 来自真实审批通知，前端不生成、不加工（除 encodeURIComponent）。
- **GET `/dlp/api/detail?mid=<encodeURIComponent(mid)>`** → 期望 `{code:"200", data: mail}`；
  mail 用 `approved, approveFlag, subject, mailFrom, toList, ccList, bccList, realDate, eml, body, attachments[]`。
  `eml/body/attachments[i]` 是后端返回的文件路径（attachment 每项 filePath）。detail URL 不带 uid。
- **POST `/dlp/api/action?mid=<enc>&cid=<cid>&act=<1|11>`**，JSON body `{uid, minfo, notes}`；
  **`act="1"`=同意/放行，`act="11"`=拒绝**（不是 accept/reject/approve）；`minfo` 必填审批理由。响应 `code==="200"` 成功。
- **GET `/dlp/api/download?filePath=<path>&fileName=<basename>`**，responseType blob；源码两参数都拼，
  `fileName=filePath.substring(lastIndexOf('/')+1)`。合法 filePath 只能来自 detail 200 的 eml/body/attachments。
- 前端 app/manifest/vendor 无 AES/CryptoJS/decrypt/密钥/签名；axios 的 btoa 只是 Basic auth 通用代码。

## 5. mid 未知密文

- scope 样本（标准 Base64，含 `+` `=`；query 中须保持 `%2B` `%3D`，raw `+` 会变空格→400）：
  `pLkn0QwjWctAscgal22bGJiD6FMP8+TUOXIJPk56uupl4mV2pH9R+Spo6torp3neIJigIhebkfc=`
  → **56 字节高熵** hex `a4b927d10c2359cb40b1c81a976d9b189883e8530ff3e4d43972093e4e7abaea65e26576a47f51f92a68eada2ba779de2098a022179b91f7`。
- 算法/密钥**未解决**。前端无解密器，唯一 mid 的 detail 是 502 没有 200 样例。
  **不要写“AES-CBC 16B IV+40B 密文”**：40 不是 16 的倍数，块对齐不成立。缺：后端源码/密钥、新的真实 mid、detail 200 JSON。
- 存档实测：坏 mid→400 `Invalid mid`；真实 mid→502 Bad Gateway（nginx）；detail POST→405；
  download 正常不存在路径→404，遍历大多 403（WAF TOP_EVENTID），部分编码变体 403→404 不等于任意文件读。
  `http_request` 对该 DLP 主机 SSL legacy renegotiation 失败可用 `curl -sk`/`--tls-max 1.2`，不要当后端全不可达。

## 6. 出结论前的红线

1. `/coremail/s?func=user:login` 的 XML 校验错误 ≠ 正常登录链路的事实；先找 `/coremail/s/json` 的 passKey 往返。
2. 签名 oracle 必须对照“无 auth 存储时空字段是正常合同”；不能把任意值被业务校验接受写成签名机制失效。
3. SM2 公钥是加密公钥不是凭据；`#!` hashPassword 不是 password 字段。
4. 没有合法凭据/登录态时（T5 的 #413/#414 仅 AlteonP cookie），只能把协议还原写成事实，不写登录绕过或未授权访问已证明。
5. 未解决的算法就保留为未解决并列出缺失 artifact；没有 200 数据/业务状态变化时 proof 停在 suspect/candidate。
