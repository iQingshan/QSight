---
name: frontend-recon
description: 前端包逆向侦察（借鉴 ARTEX api-recon 的 harvest_static / build_perm_tree）：把 SPA 的全部 JS chunk 拉下来，抽出真实接口、前端路由、权限码与硬编码凭据，再把权限码整理成越权靶点清单。当目标是 Vue/React/若依类后台、首页只有空 div、或 discover_endpoints 只拿到零星几个路径时加载。
---

# 前端包侦察（从静态资源里把后端接口和权限模型挖出来）

> 现代后台的首页 HTML 里没有接口。真接口写在 JS chunk 里，
> 权限模型写在路由守卫和 `v-hasPermi` 里。
> **只看首页 = 只看到 5% 的攻击面。**

## 什么时候用

| 现象 | 用什么 |
|---|---|
| 首页 HTML 几乎没内容，`<div id="app">` 空壳 | `harvest_frontend`（拉全部 chunk） |
| 需要 JS 执行后的 DOM / localStorage / 表单 | `browse`（真实浏览器渲染） |
| 只想要几个同源 JS 里的路径，不关心权限 | `discover_endpoints`（轻量） |
| 已经拿到权限码清单，要开始测越权 | `perm_tree`（分组 + 路由对照） |

三个采集工具不是替代关系：`harvest_frontend` 快、只看静态字节；
`browse` 慢、但能拿到运行时注入的路由和存储；先快后慢。

## 工具怎么读输出

`harvest_frontend(url, max_chunks=40)` 返回五段：

1. **首行统计** `N 个 chunk / X KB` —— chunk 只有 1~2 个说明首页没引构建清单，
   或者被登录跳转拦了（先带会话再采）。
2. **路径字面量** —— 字符串里出现的 `/xxx/yyy`。这是**最值钱的一段**：
   真实后端接口通常就在这里（`/api/v1/user/get`）。
3. **路由定义** —— `path:'/user/list'` 之类。前端路由 ≠ 后端接口，
   但它告诉你"这个系统有哪些业务模块"，用来猜接口前缀。
4. **权限码候选** —— `SYS_USER_LIST`（大写下划线）与 `system:user:add`（冒号式，若依/芋道）
   两种命名都收；`v-hasPermi` / `permission: [...]` 数组形式也解析。
5. **硬编码凭据候选** —— `apiKey / secret / token / password` 赋值的字符串字面量。
   **只是候选**：可能是占位符或前端公钥。要判断有效性，得拿它去请求看是否被接受
   （例如把它当 `Authorization` / `X-Api-Key` 发一次请求），响应正常才算事实。

`perm_tree(url, max_chunks=40)` 在同样采集之上做一件额外的事：按前缀分组。
输出形如

```
权限点 8 个 / 路由 4 条
- SYS: SYS_DEPT_EDIT、SYS_MENU_LIST、SYS_ROLE_GRANT、SYS_USER_LIST
- system: system:menu:remove、system:user:add、system:user:del
```

分组的意义：**同一前缀 = 同一资源族**。一族里有 `list` 有 `edit`，
越权点通常在"有 list 权限的身份去调 edit 接口"。

## 从权限点变成越权证据（三步）

1. **建两个身份**：注册/登录两个账号（A 普通、B 管理员；或 A/B 同权不同租户）。
   每段会话用 `credential_id` 存下来，后面靠它切身份。
2. **按权限码反推接口**：`system:user:add` → 一般是
   `POST /api/system/user` 或 `POST /api/system/user/add`。
   先拿 A 的会话请求 B 才该有的接口，看返回：
   - `403 / 401` → 权限生效，换 `:edit` / `:remove` / `:export` 再试；
   - `200` + 真实数据 → **越权已成立**，用该响应体作为证据；
   - `200` 但空 → 可能是数据隔离生效，换自己的 id 试 IDOR（`?userId=`）。
3. **落成 finding**：证据是一组对照请求（A 的会话 + B 的资源 → 200 且拿到数据），
   不是"权限码看起来像能越权"。只有拿到响应体才算。

## 采集之前先看一眼成本

- `max_chunks` 默认 40。大后台（Vue 拆几百个 chunk）给到 80~120，
  但**先跑 40 看首行统计**，只有需要更多接口时才加。
- 采集是顺序请求，限流器按 host 计；一个站别同时开多个采集。
- 明确登录后的后台：先 `http_request` 登录拿 cookie，再带同一会话采
  （静态资源通常不需要，但 `browse` 需要）。

## 已知的有效目标形态

- **webpack/Vite 老构建**：首页引 `runtime.js`，chunk 名是 hash；
  `harvest_frontend` 会顺着 `asset-manifest.json` / `manifest.json` / `.vite/manifest.json`
  把全量 chunk 排进队列，不需要手工猜 hash。
- **Vue2 + Element + 若依**：权限码是 `system:user:add`，按钮上挂 `v-hasPermi`。
  接口前缀常是 `/prod-api/`（Nginx 反代），走 `harvest_frontend` 后注意把
  `/prod-api` 剥掉再打后端。
- **React + umi/antd-pro**：路由在 `config/routes.ts` 编译进 bundle，
  权限码常见 `menu:xxx` / `button:xxx`，接口多在 `/api/`。

## 纪律

- 别把"权限码候选"直接当成漏洞。它只是**目录**，必须有一个越权响应才算事实。
- 别在同一个 chunk 集合上反复采：采一次，把端点清单一次性整理出来，
  然后按清单逐个测，而不是每想一个测点就重采一次。
- 采集结果里的 URL 若指向**别的 host**（CDN / 内网地址），先用范围策略确认能不能打，
  不能打就只把它当情报记录，不要发请求。
