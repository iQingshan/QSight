# 329 · Coremail wmCall 登录与 DLP mid 协议知识卡（T5 存档逆向）

> 时间：2026-12-17  
> 来源：**仅** `t_1a28390fb90` 已保存的 bundle / HTML / 数据库事实与 findings；本文没有发起任何外部请求。  
> 适用：后续 Coremail XT / Coremail DLP 邮箱审批类任务的前端协议还原；也可作为 skill 卡摘录。

## 0. 一句话结论

| 问题 | 存档证据能确定的答案 |
|---|---|
| 普通密码登录走哪个接口 | **不是** `wmCall('user:login')`；是 `user:passKey` 准备后，浏览器提交表单到 `POST /coremail/common/index_cmxt50.jsp?cus=1&sid=<sid>` |
| 密码怎么加密 | **SM2**：`SM2.encrypt(明文密码, key.q / X.S.encKeyQ)`，十六进制密文直接放隐藏字段 `password`；**没有 `#!` 前缀** |
| `signature` 是什么 | `base64(SHA1("accessToken="+encodeURIComponent(token)+"&timestamp="+encodeURIComponent(秒级时间戳)+"&secret="+encodeURIComponent(secret)))`；不是 HMAC，也不是每个 wmCall 都带的请求签名 |
| `signature` 从哪来 | 只从 localStorage `Coremail.auth.<uid>` 的 `{token, secret, expires}` 生成；**没有该存储时三个字段就是空串**，普通登录并不要求它 |
| wmCall 真正 URL | 默认 `X.R('s/json', {sid, func})` → `POST /coremail/s/json?sid=<sid>&func=<func>`；`user:login` 在保存的登录脚本里只用于**短信验证码发送/短信登录** |
| DLP mid 从哪来 | 仅来自审批链接 query 的 `mid`（种子 scope URL 自带）；前端不生成、不解密，只 `encodeURIComponent` 后转发 |
| DLP mid 是什么加密 | **未解决**。唯一 mid base64 解码为 56 字节高熵数据；前端（app/manifest/vendor）无任何加密/解密逻辑或密钥。旧事实中的“AES-CBC 16B IV + 40B 密文”在块对齐上不成立，是错误猜测 |
| DLP 审批动作字面量 | `act=1` = 同意（放行），`act=11` = 拒绝；**不是** `accept` / `reject` / `approve` |

---

## 1. 证据边界与文件

工作目录：`data/workspaces/t_1a28390fb90/`

| 文件 | 大小 | SHA-256 前 16 位 | 用途 |
|---|---:|---|---|
| `idx.html` | 18700 B | `1c1fe0e48ce20fc9` | 保存的 `/coremail/common/index_cmxt50.jsp?...` 登录页：`X` 全局、表单字段、`encKeyQ`、SYS_CONST |
| `main_bundle.js` / `bundle.js` | 702628 B | `1637d2259b5271f4` | 同一份主 bundle：模块 **63427** wmCall 传输、**72775** SM2、**7839** sign、**9394** 密码加密、**78672** 登录表单、**3412** 隐藏签名字段、**18607** JSON 序列化、**4882** `X.R` URL 构造 |
| `login.9cbd6.js` | 13751 B | `cc8c4b3f5e4dc33d` | chunk 535：登录 UI 流程、`user:login` 的短信调用、`user:passKey` 调用点（模块 78672 在 main bundle，本文件只负责调用） |
| `dlp/app.js` ≡ `dlp_app.js` | 9652 B | `607ae2684ba6c3be` | DLP 审批 SPA 全部业务：detail / action / download |
| `dlp/manifest.js` | 858 B | `0ccc5ee5b3895d47` | webpack runtime，无额外业务 chunk |
| `dlp/vendor.js` | 992310 B | `66440abfcf579196` | Vue / Element / axios 等；无 AES/CryptoJS/decrypt 业务代码 |
| `dlp_approve.html` | 739 B | `6ff57df85dbb370e` | 部署后的 SPA 壳：标题 `aprrovefront`，引用 manifest/vendor/app 三个静态 JS |
| `app.js`、`tmp.js`、`approve.html` | 146 / 146 / 12 B | — | 404/占位响应，不是脚本，不要当 bundle 分析 |

数据库（`data/qsight.db`，只读查询）：

- `tasks.t_1a28390fb90.scope`：两个种子 URL，其中 DLP 链接含唯一一个完整 `mid`。
- findings：`#243`（DLP detail mid 400/502，suspect）、`#244`（download filePath WAF，low/suspect）、`#245`（index uid 不反射，info）、**`#246`（新出：声称 user:login 不校验签名，low；其 oracle 不成立，见 §6）**。
- exploration facts：`#23345`（mid 解码 56B）、`#23377`（/coremail/s 的 XML 校验）、`#23380`（DLP 前端无密钥）、`#23425`（wmCall 传输部分还原）、`#23436/#23437`（签名/密码，含误读）、`#23469`（user:login 横测）。
- credentials `#413/#414`：只有 `AlteonP` 负载均衡 Cookie，不是登录态；没有可用账密、没有 `Coremail.sid` 登录会话。

---

## 2. Coremail 页面全局对象（登录页）

`idx.html` 末尾内联脚本：

```js
var $, _, X = {
  $: 'login', v: '6a9bffea', L: 'zh_CN',
  s: 'BAyPaSJJPAocnpwjIoCBjdOjsqfBjUfb',   // 一次性页面 sid；后续可能被 passKey 返回值替换
  r: '/coremail', p: '/coremail/bundle/',
  C: { ... 'setting': {
      'encKeyQ': '04cb2a720be7e352ce215579dcf12ac6a57e457dfaa96d4c2e5ba765966b78b3831466c6dafd866a746fc3857c91cd9bffc26cbb52ab7ec17a70cdaa928aa2e1e1',
      'authDeviceKeep': true, ... } }
};
X.K = X.p + 'K/KE.9cbd6.css';
```

- `X.r` 是站内 API 根：`/coremail`。`X.s` 是 sid，登录页每次响应不同（随机 TOP_EVENTID 同源噪声）。
- 可取 `X.S.encKeyQ`（即 `X.C.setting.encKeyQ`）：**130 个 hex 字符**、`04` 开头的 SM2 未压缩公钥。它是公开加密密钥，不是口令/令牌。
- `SYS_CONST.primaryDomain = "ahrcu.com"`；`formatUid()` 会把无 `@` 的用户名拼成 `uid@ahrcu.com`。

---

## 3. wmCall 传输层（模块 63427 + 4882）

### 3.1 还原后的伪代码

```js
// 63427
function M(path, params) { return X.R(path || 's/json', params); }  // 4882: X.R = s()
// 4882 的 X.R(path, params) = url(c(url(X.r, path), params))
// c(e,t) = e + ((t && t[0] !== '/') ? '/' : '') + t
// url(e, params) 末尾追加 encodeURIComponent(k)=encodeURIComponent(v)，不覆盖普通同名参数

function wmCall(func, data) {
  return b({ url: wmURL(func), data: data });
}

function wmURL(e) {
  var url = e.url, name = url || e;
  var r = /^((!)|%)([^?:]+):?([^?]*).?(.*)|[/?]|jsp/.exec(name);
  return M(
    r ? (r[1] ? (r[2] ? 'XT/jsp/' : 'common/') + r[3] + '.jsp'
                + (r[4] ? '?func=' + r[4] + (r[5] ? '&' : '') : (r[5] ? '?' : '')) + r[5]
             : name)
      : url,                                  // ← 对 'user:login'，regex 不匹配，url 是 undefined
    Object.assign({ sid: X.s },
      Array.isArray(e) ? omit(e, ['url']) : (r ? 0 : { func: e }))
  );
  // undefined → M(undefined, {sid, func}) → M('s/json', {sid, func})
}
```

对字符串 `func` 的三条路由：

| func 形状 | 实际路径 |
|---|---|
| `!name` | `/coremail/XT/jsp/<name>.jsp?...` |
| `%name` | `/coremail/common/<name>.jsp?...` |
| 含 `/`、`?` 或 `jsp` 的 URL | 原样路径 + `sid` 等 query |
| **其他所有（含 `user:login`、`user:passKey`、`user:getAttrs`）** | **`/coremail/s/json?sid=<sid>&func=<func>`**（`: ` 被 `encodeURIComponent` 编为 `%3A`） |

所以：

```text
wmCall('user:passKey')
→ POST https://mail.ahrcu.com/coremail/s/json?sid=<当前X.s>&func=user%3ApassKey
wmCall('user:login', {smsaddr: ...})
→ POST https://mail.ahrcu.com/coremail/s/json?sid=<当前X.s>&func=user%3Alogin
```

**保存的交换记录中没有任何 `/coremail/s/json` 请求**；T5 已测的 `/coremail/s?func=user:login` 是另一个（很可能是旧版/独立）URL，两次结论不能互相替代。

### 3.2 b() 的请求头和 body

```js
e.type = e.type || 'POST';
e.headers.Accept = 'text/x-json';
if (typeof e.data === 'object') {
  e.data = customJsonStringify(e.data);   // 模块 18607：紧凑 JSON，Date → "!!date '...'"
  e.contentType = 'text/x-json; tz="' + (X.u.time_zone || '') + '"';
} else {
  e.contentType = 'application/x-www-form-urlencoded; charset=UTF-8';
}
$.ajax(e);
```

- **方法**：POST。
- **query 带 `sid` 与 `func`；body 只放调用方 data，不混入 `sid`/`func`**（#23425 说“data 注入 {sid,func,...t}”是误读）。
- data 为对象 → `Content-Type: text/x-json; tz="<timezone>"`，body 是 JSON 字符串；`user:passKey` 不传 data → body 空、contentType 为 urlencoded。
- `Accept: text/x-json`；传输层不添加 `Authorization`、`X-CSRF-Token` 等自定义认证头（浏览器自带 Cookie 除外）。
- 响应按 JSON 解析：`code === 'S_OK'` 时 resolve `var`；其它 code/HTTP 非 200 走 reject。
- **没有 `signature`/`nonce`/`token` 的通用请求头或 query 注入**；`sign()` 不被 wmCall 调用。

---

## 4. 普通密码登录的完整前端流程（模块 78672 + 3412 + login chunk）

### 4.1 顺序

1. `GET /coremail/index.jsp`（或 `common/index_cmxt50.jsp`）返回 SPA/表单壳，得到 `X.s`、`X.S.encKeyQ`。
2. 点击「登录」→ `Ee(ye)` → `B.action(ye)` → 调用 `t()`：
   - **`wmCall('user:passKey')`**：无 data；见 §3 的 URL。
   - 成功回调 `var t = $('#fakePassword').val(), n = e.key.q;`
   - `n && t && $('#password').val(c(t, n))`，`c = module 9394.encrypt = module 72775.doEncrypt`（SM2）。
   - `y(e.sid)`：`X.s = e.sid`，并 `z({sid:e.sid})` 把表单 `action` 的 `sid` 参数替换为新 sid。
   - `z(z().replace(/#.*/,'') + u(t))`：在表单 action 后加 `#!` + `hashPassword(t)`。
   - `.then(ye)` 继续真正提交。
3. `ye()`：
   - `B.formatUid(); e = B.getFullUid();`
   - 有 `authDeviceKeep` → `K.K(e)`（模块 3412）：从 localStorage 填 `accessToken`/`timestamp`/`signature`；`nonce=''`；`device` 填 JSON（若 localStorage 可用）。
   - `x(pe) || ve.submit()`：普通表单 jQuery submit。
4. **真正提交**：`POST /coremail/common/index_cmxt50.jsp?cus=1&sid=<passKey 返回的新 sid>`，body 为下列表单字段（**不是** `wmCall('user:login')`）。

### 4.2 表单字段（`idx.html` 原样）

```html
<form action="/coremail/common/index_cmxt50.jsp?cus=1&sid=BAyPaSJJPAocnpwjIoCBjdOjsqfBjUfb"
      method="post" class="j-login-form u-form">
  <input type="hidden" name="locale" id="locale" value="zh_CN" />
  <input type="hidden" name="nodetect" value="false"/>
  <input type="hidden" name="destURL" value=""/>
  <input type="hidden" name="supportLoginDevice" value="true" />
  <input type="hidden" name="accessToken" class="j-access-token" value="" />
  <input type="hidden" name="timestamp" class="j-timestamp" value="" />
  <input type="hidden" name="signature" class="j-signature" value="" />
  <input type="hidden" name="nonce" class="j-nonce" value="" />
  <input type="hidden" name="device" class="j-device" value="" />
  <input type="hidden" name="supportDynamicPwd" value="true" />
  <input type="hidden" name="supportBind2FA" value="true" />
  <input type="hidden" name="authorizeDevice" class="j-authorizeDevice"/>
  <input type="hidden" name="loginType" value="" />
  <input type="hidden" name="lookupCallback" value="" />
  <input type="text" name="uid" id="uid" value=""/>
  <input type="hidden" name="password" id="password"/>         <!-- 填 SM2 十六进制密文 -->
  <input type="password" id="fakePassword"/>                   <!-- 无 name，不提交 -->
  <input type="text" name="smsaddr" .../>
  <input name="verifyCode" maxlength="4" .../>
  <input type="text" name="verifyCellCode" maxlength="6" .../>
  <input type="hidden" name="action:login" />                  <!-- 空值，但存在；仅切换 locale 时被移除 -->
</form>
```

- 最终 HTTP body 里 **`password` 是 SM2 密文**，不是明文，也不是 `#!...`；
- `action:login=` 空值字段在普通登录时保留；
- `#!<hash>` 在 URL fragment 里，**浏览器不会把它发给服务器**；它服务于登录失败重载后的 `loadPassword` 预填/记住密码；
- `device` JSON 形状（仅当 localStorage 可用）：`{uuid, imie, friendlyName, model, os, osLanguage, deviceType}`；`uuid === imie === deviceType.toLowerCase() + model/os`；`deviceType` 默认 `Webmail`（toAdmin 为 Hxphone/Webadmin/Archadm 时对应）；不提交时为空串。
- `nonce` 被明确设为 `''`；保存的 bundle 里没有生成 nonce 的代码。

### 4.3 SM2 密码加密（模块 72775 / 9394）

```js
// 9394
var a = X.S.encKeyQ;
encrypt = doEncrypt;                       // 72775
pwd(e) = a ? doEncrypt(e, a) : e;

// 真实密码（走 index_cmxt50.jsp 表单）
$('#password').val(doEncrypt(plainPassword, e.key.q));   // e 来自 wmCall('user:passKey')
```

`doEncrypt(msg, publicKeyHex, cipherMode = 1)`（sm-crypto 风格 SM2，模块 72775）：

- 曲线 SM2；公钥 `04||X||Y`（130 hex），内部取 `a.substr(a.length-128)`，即密文里 C1 只含 `X||Y`，不再带 `04` 前缀。
- **默认 `cipherMode = 1` → 输出 `C1 || C3 || C2` 的 hex**：
  - C1 = 128 hex（临时公钥 X||Y）；
  - C3 = 64 hex（SM3 摘要）；
  - C2 = 2×明文长度 hex（与 KDF 流异或后的密文）。
- 对 ASCII 密码 `pwd`：密文长度 = `128 + 64 + 2*len(pwd)` 个 hex 字符（非 ASCII 按 UTF-8 字节数）。可据此做离线自检。
- **实际登录用 `user:passKey` 返回的 `key.q`**；页面 `X.S.encKeyQ`（示例值上面的 `04cb2a72...`）是模块 9394 `pwd()` 的框架默认公钥（找回/改密等表单加密），可能同值也可能轮换，**以 passKey 响应为准**。存档没有 passKey 响应，无法比较二者。

#### 不要混淆：`hashPassword` 的 `#!` 是另一套固定密钥

```js
// 9394（只在 78672.action 中调用一次，放 URL hash）
hashPassword: e => e ? '#!' + doEncrypt(e, '04896de203670e6adc9f4d2c04383192ba276d692a40f36266defc94b7769396608627c70c8e7949e80c622ba2e81115b49488e9ae2f53a91ffea6c765543b8903') : ''
loadPassword: 匹配 location.hash 的 /^#!(\w+)$/，用固定私钥
  'a1904760c62cca8a1a53f8e1ba448f92d84907a46aa16d78f5993d0f84c1864f' doDecrypt 后填回 #fakePassword
```

- 这对固定公/私钥只用于 **客户端把密码放进 URL `#!` 片段再在下次载入时解密预填**（“记住密码”式混淆）。
- **它不是 `password` 字段的值，也不发到服务器**；不要把 `#!` 密文当登录口令去测。
- 旧事实 `#23437` 的“password 用 SM2 公钥加密为 '#!'+SM2(pwd, pubkey)”把这两条路径混在一起，错误。

---

## 5. `signature` / `accessToken` / `timestamp` / `nonce`（模块 7839 + 3412）

### 5.1 生成规则

```js
// 7839
sign(uid, nowSec = Math.ceil(Date.now()/1000)) {
  const rec = JSON.parse(localStorage.getItem('Coremail.auth.' + uid) || '{}');
  const { token, secret, expires } = rec;
  if (token && !(expires && nowSec && Math.ceil(expires/1000) < nowSec)) {
    const u = encodeURIComponent;
    const ts = nowSec;
    return {
      accessToken: token,
      signature: sha1B64(
        'accessToken=' + u(token) +
        '&timestamp=' + u(ts) +
        '&secret=' + u(secret)
      ),
      timestamp: String(ts)
    };
  }
  // 无/过期：顺手删旧 storage 键 Coremail.token.<encodeURI(uid)>、
  // Coremail.secret.<...>、Coremail.nonce.<...>，返回 undefined
}
```

- 哈希是 **SHA-1 摘要的原始 20 字节的“标准 Base64”**（模块 43907 `sha1B64`，UTF-8 输入，带 `=` 填充）。
- **不是 HMAC-SHA1**：`secret` 直接作为拼接串的 `secret=` 参数再整体 SHA1；没有额外 HMAC key。
- 拼接顺序与大小写固定：`accessToken=...&timestamp=...&secret=...`。`accessToken`、`timestamp`、`secret` 三值分别 `encodeURIComponent`；timestamp 是**秒**（`Math.ceil(ms/1000)`，最终 `timestamp` 字段是十进制字符串）。
- 存储键是 `Coremail.auth.<uid>`（不是 `Coremail.token.<uid>`；后者只是过期清理时删的旧/附属键）。uid 取完整邮箱地址（如 `zhangguichang@ahrcu.com`）。

### 5.2 何时带上

`3412.K(uid)`（`K.K(e)`）在 `ye()` 提交前被调用：

- 填表单隐藏域：`.j-access-token`→`accessToken`，`.j-timestamp`→`timestamp`，`.j-signature`→`signature`；组件值语义就是 HTML 的 `name` 字段。
- `.j-nonce` 永远 `''`；`.j-try-collect` 置 `true`（保存的 HTML 里没有该输入，且即使有也无 `name`，不提交）。
- 只有 localStorage 里存在有效 `Coremail.auth.<uid>` 的 `token && secret` 时才产出三个非空值；否则 7839 `sign()` 返回 undefined → `{}` → 三个字段都是空串。
- **只有上述 `Coremail.auth.*` 数据存在时才带签名；普通匿名登录（浏览器无该存储）时是空值。**
- 保存的 bundle 只读 `Coremail.auth.*`，**没有找到写入它的代码**。它应由登录后/其它 chunk（可能“信任设备/自动登录”流程）写入，或用户浏览器已有；本次没有保存。`nonce` 没有生成方。

### 5.3 对 finding #246 的纠正（重要）

`#246` 证据：对 `/coremail/s?func=user:login` 带任意 `signature=abc&accessToken=xyz&timestamp=1700000000`，返回 202 `FA_INVALID_PARAMETER`（先报 `uid`/`password` required），据此称“服务端不校验签名、签名形同虚设”。

该 oracle 不成立：

1. 正常密码登录前端根本不走 `/coremail/s?func=user:login`，而走 `/coremail/s/json?...&func=user:passKey` → 表单 `index_cmxt50.jsp`（§3/§4）。即使该旧端点真不校验，也不能推出登录签名可绕过。
2. 按前端合同，**没有 `Coremail.auth.<uid>` 时 `accessToken/timestamp/signature` 本来就都为空**。服务端对无/假签名的普通账密登录请求继续做 uid/password 校验，是预期行为；相反若某请求被“签名错误”硬拒，才与前端匿名登录矛盾。
3. 真正能验证“签名被校验”的 oracle 应针对**带已有 `accessToken`/`secret` 的自动登录/信任设备流程**：拿合法的 accessToken+secret 生成签名，比较正确签名 vs 篡改 signature/过期 timestamp 的响应差异。T5 无该存储/密钥，不能写“已证明签名机制形同虚设”。

同理，旧事实“明文 password 恒报 required → 需按 timestamp/signature/nonce/accessToken 加密”是把**SM2 公钥加密**错归给**签名**。前端合同是：`password` 放 SM2(key.q) 密文；signature 只是另一组可空隐藏字段。

### 5.4 wmCall('user:login') 到底在哪用

`login.9cbd6.js` 只有两处 `user:login` 调用，均为短信：

```js
// 发短信验证码（第 2 个参数是图形验证码 verifyCode，supportSms:2）
wmCall('user:login', { smsaddr: phone, verifyCode: captcha, supportSms: 2 })
// 短信验证码登录
wmCall('user:login', {
  smsaddr: phone, verifyCellCode: smsCode,
  face: $('#face').val(), locale: $('#locale').val(), returnMainURL: true
}).then(r => { location.href = r.mainURL })
```

未在保存脚本中发现给普通账密登录用的 `wmCall('user:login')` 调用。旧事实把它当作密码登录主接口，并在 `/coremail/s?func=user:login` 上做的明文/签名变异，只能作为**另一个旧端点的行为**记录，不能当 Coremail 登录协议主链。

---

## 6. DLP 审批前端协议（`dlp/app.js`）

### 6.1 API 前缀与路由

```js
function apiPrefix() {
  if (VUE_APP_API_PREFIX) return VUE_APP_API_PREFIX;        // 此构建未定义
  const m = location.pathname.match(/^\/([^\/]+)\//);       // '/dlp/approve/' → m[1]='dlp'
  return m && m[1] ? `/${m[1]}/api` : '/api';               // → '/dlp/api'
}
// Vue Router mode:'history', base: window.__BASE_PATH__ || '/'; routes: /approve, /details
```

部署路径 `/dlp/approve/` 或 `/dlp/details` 都会得到 `/dlp/api`。`dlp_approve.html` 的内联脚本把 `__BASE_PATH__` 设为 pathname 首段 `'/dlp/'`；manifest 只加载 `app` 一个业务 chunk，无隐藏其它路由。

### 6.2 查询参数角色

页面 mounted：`this.mid = $route.query.mid; this.cid = $route.query.cid; this.uid = $route.query.uid; this.repeat = $route.query.repeat;`

| 参数 | 来源/用途 |
|---|---|
| `mid` | 审批通知链接 query；直接原样作为 detail/action 的必填标识；**前端不生成、不加工（除 encodeURIComponent）** |
| `cid` | `mail`（种子值）等分类；action query 原样拼接（未编码） |
| `uid` | 显示/动作上下文；只在 action body `{uid,...}` 中提交；detail 不带 uid，uid 变化只改 SPA 壳 |
| `repeat` | 仅影响前端“重复审批”的展示文案；不发给后端 |

种子 scope（也是唯一完整 mid 样本）：

```text
https://mailsp.ahrcu.com:23068/dlp/approve/?cid=mail&uid=zhangguichang@ahrcu.com&mid=pLkn0QwjWctAscgal22bGJiD6FMP8%2BTUOXIJPk56uupl4mV2pH9R%2BSpo6torp3neIJigIhebkfc%3D
```

### 6.3 三个后端接口（app.js 原文还原）

| # | 方法与 URL | 参数/body | 前端期望/后续使用 |
|---|---|---|---|
| 1 | `GET ${api}/detail?mid=` + `encodeURIComponent(mid)` | 无 body；不传 uid/cid | 响应 JSON：`{code:"200", message?, data: mail}`；`mail` 使用 `approved, approveFlag, subject, mailFrom, toList, ccList, bccList, realDate, eml, body, attachments[], approveFlag...`；`eml`/`body` 是服务端返回的文件相对路径（初始示例 `1/2/mail.eml`、`body.html`）；`attachments[]` 每项是一个 `filePath` |
| 2 | `POST ${api}/action?mid=` + `encodeURIComponent(mid)` + `&cid=` + `cid` + `&act=` + `act` | body **JSON**：`{uid: t.uid, minfo: form.minfo, notes: form.notes}`；`act` 来自按钮：**`"1"`=同意/放行，`"11"`=拒绝** | 响应 `code==="200"` 才显示成功；`approveFlag` 中是否含 `accept` 决定前端颜色；`minfo` 表单必填（审批理由），`notes` 任意 |
| 3 | `GET ${api}/download?filePath=` + `filePath` + `&fileName=` + `fileName` | `filePath` 是 detail 返回的 `attachments[i]`（或 `eml`/`body`）原字符串；`fileName` 是 `filePath.substring(lastIndexOf('/')+1)`；`responseType:'blob'` | 附件/正文下载；不是按 mid 下载，而是按 detail 泄露出的路径 |

- detail 对坏 mid 返回 400 `"Invalid mid"`；唯一真实 mid 返回 502 Bad Gateway（nginx 150B）——存档里没有 200 的 detail 响应，所以 `eml/body/attachments` 的真实路径格式未知。
- facts 里做过 `act=approve/reject/accept`，**不是**前端实际按钮字面量；正确值为 `1`/`11`（不过真实 mid 在动作校验前已 502，尚无两者返回差异）。
- 旧事实 `#23352` 说“download 仅接受 filePath，fileName 不被接受”与源码不一致：源码**必带 fileName**（虽然它多半只用于建议下载名）；没有真实 detail 路径前，此点未验证。
- 前端 app 不发送任何 Authorization/X-Auth-Token，也没有登录态读取；axios 同源默认带 Cookie 行为而已，但 200 detail 响应并不可得。

### 6.4 mid 格式与“加密”状态

```text
scope 里 URL 编码值：...FMP8%2BTUOX...pH9R%2BSpo...bkfc%3D
                      decodeURIComponent 后 = pLkn0Qwj...FMP8+TUOX...pH9R+Spo...bkfc=   （标准 Base64）
base64 decode → 56 字节：
a4b927d10c2359cb40b1c81a976d9b189883e8530ff3e4d43972093e4e7abaea65e26576a47f51f92a68eada2ba779de2098a022179b91f7
```

- 标准 Base64 字母表（含 `+`、`/` 的可能位置、`=` padding），**不是 URL-safe base64**；在 HTTP query 中必须保留 `%2B`/`%3D` 或使用 `encodeURIComponent`。直接放 raw `+` 会被解成空格（存档事实：raw/`+→空格` 得 400）。
- 56 字节，高熵（唯一字节 51/56）。**不能**由此得知算法或结构。
- **旧推断“AES-CBC 16B IV + 40B 密文”不成立**：AES/SM4 CBC 密文必须 16B 对齐，`56-16=40` 不是 16 的倍数。不能写进结论；最多只能说“可能是带 nonce/tag 的 AEAD 或服务端不透明 token”，仍需后端证据。
- `dlp_app.js` / `manifest.js` / `vendor.js` 全量 grep：无 `CryptoJS/AES/decrypt/encrypt/crypto` 业务代码，无 localStorage token/secret，无 md5/sha 签名逻辑；axios 里的 `btoa` 只是 HTTP Basic auth 通用代码，与 mid 无关。**mid 的解密/生成在后端**：没有可从前端提取的密钥/算法；没有第二个 mid 样本可做差分。
- 需要补的缺失物：DLP 后端 jar/source/配置或密钥；一封新的真实审批通知链接（另一个 mid）；detail 200 的 JSON 样例（以拿到 filePath 形状）。在仅有 T5 存档的条件下，这部分应明确列为**未解决**，不要升级为漏洞结论。

### 6.5 已有 DLP 状态（仅引用，不重测）

- #243：`/dlp/api/detail?mid=abc|test|e30=`→400 `Invalid mid`；唯一真实 mid→502。detail POST→405。无 200 数据，仍是 **suspect/proof_level 2**，不能升 impact。
- #244：`download?filePath=test.txt`→404；`/etc/passwd` 等→403（WAF TOP_EVENTID）；部分编码变体 403→404 只说明 WAF 黑名单差异，后端仍从存储基目录解析，未证明任意文件读。low/suspect。
- #245：`index_cmxt50.jsp?uid=` 只是静态 SPA 壳；uid 不反射、匿名/带凭据正文一致（随机 TOP_EVENTID 除外）。info，无越权面。
- 传输：`http_request` 对该 DLP 主机会 `UNSAFE_LEGACY_RENEGOTIATION_DISABLED`；存档里 curl `--tls-max 1.2`/`-sk` 可达。这是工具兼容性，不是“后端全不可达”。但真实 mid 的 502 是 HTTP 层实际响应，仍需与 TLS 问题分开。

---

## 7. 旧事实/新 finding 中需要更正的误读

| 旧说法（出处） | 存档源码显示 |
|---|---|
| wmCall 登录提交 `POST /coremail/s?func=user:login`（#23377/#23425/#23436） | 默认 `POST /coremail/s/json?sid=...&func=user%3Alogin`；普通账密登录是 `user:passKey`→表单 `index_cmxt50.jsp` 提交 |
| wmCall 的 data 混入 `{sid, func:'user:login', ...t}`（#23425） | `sid`/`func` 在 URL query；body 只有调用方 data（对象时 JSON） |
| password 加密成 `#!`+SM2（#23437） | 隐藏 `name=password` 值是**无前缀** SM2(key.q) hex；`#!`+SM2(固定公钥) 是 `hashPassword`，仅放 action fragment 供本地预填 |
| signature 是 accessToken/timestamp/secret 的 HMAC（#23375） | 是 **SHA1 后标准 Base64** 的明文拼接哈希，不是 HMAC；且非通用 wmCall 签名 |
| 明文 password 被拒 → 需 timestamp/signature/nonce 加密（#23383/#23436） | 需的是 SM2 公钥加密的 `password`；签名是可选 localStorage auth 字段，无该数据时为空 |
| user:login 不校验签名/签名形同虚设（#246） | oracle 无效：正常账密登录非该端点；无 auth 存储时签名字段本应为空；无法证明签名机制失效。不要把 #246 当已验证漏洞/报告主结论 |
| 其他 func 在 `/coremail/s` 都 403「method 不存在」，所以 passKey 不可用（#23469 引申） | 那只测了 `/coremail/s`；前端调用的是 `/coremail/s/json` 且需当前页面 `sid`（很可能还要页面 Cookie）。`/s/json` 在存档中根本没被请求过 |
| DLP 拒绝 act=`reject`/`accept`/`approve` | 按钮模板：同意 `onSubmit("1")`、拒绝 `onSubmit("11")`；字面量为 `1`/`11` |
| download 仅接受 filePath（#23352） | 源码拼 `filePath` 与 `fileName` 两参数；fileName 由路径 basename 生成 |
| mid 是 AES-CBC 16B IV+40B 密文（#23345） | 40B 非 AES 块长倍数；算法未定，不能这么写；仅确认 Base64→56B 高熵、前端无解密器 |

---

## 8. 还缺什么 / 下一步取哪件证据（在授权范围内，当前未执行）

1. **Coremail `/coremail/s/json` 的真实往返**：带 GET index.jsp 的 Cookie 与新鲜 `X.s`，`POST /coremail/s/json?sid=<sid>&func=user%3ApassKey`，`Accept: text/x-json`，记录返回的 `key.q` 与 `sid`。这是补齐“key.q 是否=encKeyQ、sid 如何轮换、passKey 是否需 Cookie”的缺失件。存档目前 0 条。
2. **一次正常 SM2 登录请求样本**：需一个有效账号和明文密码（T5 无）；用 `key.q` 按模式 1 加密后，观察提交到 `index_cmxt50.jsp` 的 body 字段和后续 Cookie/重定向。没有凭据时不要继续轰炸该接口。
3. **写入 `Coremail.auth.<uid>` 的代码**：登录后 bundle/信任设备流程才有；本次只有读取和签名，故无法从存档生成合法 accessToken/secret，也无法验证服务端是否校验。
4. **DLP 新的有效 mid**（来自真实审批通知/邮件），以及 `detail` 一次 200 的完整响应，才能拿到 `eml/body/attachments` 路径并验证 `download` 合法调用/`action` 的 `act=1/11` 响应。
5. **DLP 后端程序/配置/密钥** 或受控密钥 oracle：才可能还原 mid 的生成/加密（前端无密钥，56B 不能仅凭长度定型）。
6. 传输说明：用 curl `-sk` / `--tls-max 1.2` 时只是绕过工具 TLS legacy renegotiation；不要把 TLS 入口失败写成“后端不可达/环境关闭方向”。

---

## 9. 可复用检查清单（下次遇到同类页）

- [ ] 查页面内联 `X.s` / `X.r` / `X.S.encKeyQ`；`X.r` 是否 `/coremail`。
- [ ] 在 bundle 找 `wmCall=function`、`wmURL`、`s/json` 默认值；**不要凭名字猜 `/coremail/s`**。
- [ ] 找 `user:passKey` 的响应使用：`e.key.q`、`e.sid`；找 `fakePassword` 与 `#password` 两个 input 的区别。
- [ ] `doEncrypt` 默认 cipherMode=1 → C1C3C2；输出长度可自检；`hashPassword` 固定公私钥只用于 `#!` 片段。
- [ ] 找 `sign:function` 的 storage key、拼接顺序、哈希类型、是否 HMAC、时间戳单位；确认 transport 是否真的使用它。
- [ ] SPA 找 `$http`/`.get(`/`.post(` 与按钮 `onSubmit("...")` 的字面量；参数是否 `encodeURIComponent`；base API 前缀从 pathname 首段推导。
- [ ] 对不透明 token：只写 Base64 解码后的字节数与十六进制；算法/密钥无证据就写“未解决”，不要用不合块长的“IV+密文”猜测。
- [ ] finding 的 oracle 必须区分“另一个端点的校验错误”“可空签名字段”“真正签名验证路径”；否则宁可保留为未验证假设。
