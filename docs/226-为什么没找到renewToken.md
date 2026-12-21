# docs/226 · 为什么没找到 `/jeecgboot/api/tesa/user/renewTokenByOldToken`

> 数据：库里唯一任务 `t_1a274cbae8c`（"德莎"，scope = visitor + smartlink，goal = 获取服务器权限或者web权限）。
> 只读分析，未动任务。另有几次对外只读 GET 用于确认端点存在性。

---

## 0. 先确认：端点是真存在的

```
GET https://smartlink.tesa.cn/jeecgboot/api/tesa/user/renewTokenByOldToken
  → 200 {"success":false,"message":"不支持GET请求方法，支持以下POST"}
GET https://smartlink.tesa.cn/jeecgboot/api/tesa/   → 401（模块存在，要身份）
GET https://smartlink.tesa.cn/jeecgboot/api/        → 404
```

也就是说：**前缀 `/jeecgboot/api/` 是 404，但 `/jeecgboot/api/tesa/` 是 401** —— 这是一个
"存在但没被枚举到"的业务模块。

---

## 1. 审计日志：这个任务里这些请求一次都没发生过

| 指标 | 实测 |
|---|---|
| `/jeecgboot/api/*` 的请求 | **0 次** |
| `/js/*.js` 的请求 | 5 次（visitor 的 `login.js` ×4 + 一个 404 的 `webjars/app.5de26223.js`） |
| `harvest_frontend` 调用 | 2 次，**都在 visitor**，smartlink 上 0 次 |
| `discover_endpoints` | 5 次（smartlink 5 次），但它只汇总"已见过的流量"，不会发现新路径 |
| smartlink 上的主要路径 | `/jeecgboot/sys/*`（标准 JeecgBoot 接口）为主，`/jeecgboot/jmreport/*` 404 |
| skill 加载 | `api-recon` 4、`tech-stack-playbooks` 2、**`frontend-recon` 0** |

关键动作发生在意图 #154（登录剧本）：worker 直接在 bash 里 `curl -s "https://smartlink.tesa.cn/js/index-Dz_LvLvS.js"` 存到工作区，再 `grep` 它
（tool_runs：`curl -s ".../js/index..."`、`curl -s ".../js/Login..."`）——**绕过了
`harvest_frontend`（不落台账、不进覆盖台账）**，而且只下了 index.js 一个文件。

---

## 2. 这个接口为什么不在 index.js 里

`index.js`（5MB）里：

```
"renewToken" : 0    "oldToken" : 0    "api/tesa" : 0    "/api/" : 7（都不是它）
"tesa" : 121（全是 SVG 图标 id：icon-tesa-*）
```

它存在于 **458 个懒加载 chunk** 之一（`index.js` 里全是 `"./Xxx-hash.js"` 引用；
`_app.config.js` 里 `VITE_GLOB_API_URL="/jeecgboot"`、`OPEN_QIANKUN="true"`，
是个 qiankun 微前端 + Vite 动态 import 的 SPA）。

我按名字筛了 53 个"看起来相关"的 chunk（`Account*/Login*/Token*/Auth*/User*` 等）逐个拉下来 grep：
**没有命中**。要命中只能**把 458 个 chunk 全部拉下来全文 grep**（或从 chunk 里的接口字符串汇总）。

`harvest_frontend` 的现状：`max_chunks` 默认 8，只跟入口页 `<script src>` / `modulepreload`
和单层 `"./x.js"` 名字 —— 拿不到 458 个；而这次连 smartlink 上的 `harvest_frontend` 都没跑过。

---

## 3. "不是有专门的 skill 吗" —— 为什么没起作用

`skills/frontend-recon/SKILL.md` 的描述就是"把 SPA 的全部 JS chunk 拉下来，抽出真实接口、
前端路由、权限码"——正是干这件事的。但这次它 **0 次加载**（skill_usage 里只有 api-recon 4 / tech-stack 2）：

1. **skill 是"按需加载"**：worker 只有自己决定调 `load_skill` 才拿得到；技能的提示靠
   "意图/最近事实的**词面重叠**"排序推荐，这次被 `api-recon` 抢了（api-recon 4 次）；
   frontend-recon 的触发词没有强制命中（`_app.config.js` / `chunk` / `index-*.js` 这类词不在它的打分里，
   只有 API/swagger 这类在 api-recon 里）。
2. **即使 load 了，也只是"方法论"**：真正干活的工具 `harvest_frontend` 本身能力不足（max_chunks=8、
   只解析一层、不遍历动态 import），skill 说"拉全部 chunk"但工具做不到，worker 就退化成
   `bash curl + grep index.js`（只下主 bundle），而主 bundle 里没有这个接口。
3. **bash curl 绕过台账**：worker 自己 curl 的 JS 不进 `exchanges`、不进 `known_endpoints`，
   覆盖台账（docs/220）看不到"前端还有哪些 chunk 没拉"，也就不会派"继续拉 chunk"的意图。

---

## 4. 还有一条本可以命中的路：前缀枚举

`/jeecgboot/api/` 404 但 `/jeecgboot/api/tesa/` 401 —— 只要有人猜过
`{API_BASE}/api/{品牌词}/` 就能看到 401。

* API 基址是**已知**的：`_app.config.js` → `VITE_GLOB_API_URL="/jeecgboot"`；
* 品牌词是**已知**的：任务标题"德莎"、页面 title "SmartLink"、SVG 图标 `icon-tesa-*`（121 处）；
* 但覆盖派单的"前缀探测"只用了 JeecgBoot 标准前缀（`/sys`、`/online`、`/jmreport`），
  从没把 `api/{brand}` 当候选前缀 → `/jeecgboot/api/*` 一次没打。

---

## 5. 方案（改什么才能下次抓到）

### P0-1　`harvest_frontend` 真正的"全量 chunk 枚举"

* 从入口页拿 entry chunk → 从 entry 里解析**所有** `"./X.js"` / `import("X")` 引用（这次 458 个）
  → 并发下载（上限默认 40–60，按名字优先 user/api/token/auth/login，超出截断并记 fact）；
* 对每个 chunk 跑同一套抽取（`/api/...`、`url:`、`fetch(`、`axios.`、接口字符串拼接）→ 汇总成端点清单；
* 结果落 `assets`（endpoint）+ fact；把 `known_endpoints` 的"前端来源"接上（现在只认 assets/2xx）。

### P0-2　触发条件 & skill 强制

* 入口页/`_app.config.js` 里出现 `VITE_GLOB_API_URL` 或 `.js` 资源 → **每次每 host** 自动派一条
  `harvest_frontend`（这次 smartlink 0 次）；
* worker 提示里加："看到 `.js`/chunk/前端资源 → 先 `load_skill(frontend-recon)`"；
* 技能打分里给 frontend-recon 加词：chunk / .js / index- / modulepreload / _app.config / 前端。

### P0-3　bash 下载的文件也进台账

worker 用 bash `curl` 下到工作区的 JS/文件 → 记一条 fact + asset（路径/大小/来源 URL），
覆盖台账能看到"已下载但没解析/没下载完"，不会再"下了 1 个 chunk 就当看过了"。

### P0-4　品牌词派生前缀

* 拿到 `API_BASE`（`/jeecgboot`）+ 品牌词（页面 title / 任务标题 / `icon-tesa-*` 之类）→ 生成候选前缀
  `{base}/api/{brand}/`、`{base}/api/{brand}/user/`；
* 一次 `probe_many` 打状态码：`/jeecgboot/api/tesa/` → 401（存在）→ 派"继续枚举该前缀下的子路径"。
* 这一步不需要猜 `/jeecgboot/api/tesa/user/renewTokenByOldToken` 全路径，只要撞对模块前缀。

### P0-5　`discover_endpoints` 别只吃存量

它现在只汇总"已见过的流量"，对"没打过的路径"零贡献。改成：从已抓到的 JS 文本/响应体里
再抽一遍 `/xxx/yyy` 形态的字符串（含 chunk 内的）——这是 `renewTokenByOldToken` 唯一在 JS 里的形态。

---

## 6. 验收

| 指标 | 现状 | 目标 |
|---|---|---|
| smartlink 的 `harvest_frontend` 调用 | 0 | ≥1（每 host 自动） |
| 已下载的 chunk 数 / 总 chunk 数 | 1 / 458 | ≥80%（或按名字优先 ≥40 个） |
| `frontend-recon` 加载 | 0 | 看到 .js 时 ≥1 |
| `/jeecgboot/api/*` 请求 | 0 | ≥1（前缀探测） |
| 由 JS 抽出的端点入 `assets` | 0（chunk 没拉） | ≥50 |
