# 76 - 前端侦察与 MCP 技能借鉴（ARTEX skill 落地）

> 来源：ARTEX `skills/api-recon/{harvest_static.py, build_perm_tree.py}` 与
> `skills/scopesentry/SKILL.md`。目标不是抄脚本，是**把它的方法论变成 QSight 里模型真能调到的动作**。

## 1. 结论先行

| ARTEX 的东西 | QSight 里的形态 | 位置 |
| --- | --- | --- |
| `harvest_static.py`（Node/Playwright 抓 chunk 248 行） | 工具 `harvest_frontend(url, max_chunks)`，纯 httpx，无浏览器依赖 | `qsight/core/tools.py` |
| `build_perm_tree.py`（权限树 210 行） | 工具 `perm_tree(url, max_chunks)`，按前缀分组权限点 + 路由对照 | `qsight/core/tools.py` |
| `api-recon/SKILL.md`（19KB 方法论） | 原样收录为技能 `api-recon` | `qsight/skills/api-recon/` |
| —（QSight 自己的使用说明缺失） | 新技能 `frontend-recon`：什么时候用、输出怎么读、怎么变越权证据 | `qsight/skills/frontend-recon/SKILL.md` |
| `scopesentry/SKILL.md`（第三方平台 MCP 指南） | 抽象成 `mcp-playbook`：MCP 工具的通用操作纪律（ID 不用名字、先 count 再翻页、失败判读表） | `qsight/skills/mcp-playbook/SKILL.md` |

工具面从 35 → **37**，核心必留仍是 20 个，靠意图词面裁剪决定这两个上不上场：

```
"枚举前端 js chunk 提取接口"  → harvest_frontend ✓ (24 个工具)
"测试越权 水平越权 idor"      → perm_tree ✓       (23 个工具)
"sql 注入 报错"              → 两个都不带        (23 个工具)
```

## 2. 为什么不照抄 ARTEX 的脚本

ARTEX 的 `harvest_static.py` 依赖 Node + Playwright：起浏览器、拦截网络、注入 hook。
在 QSight 里这条路有三个硬伤：

1. **重**：一个采集要起 Chromium，容器里还得装内核（`browse` 已经吃过这个亏）。
2. **慢**：SPA 首屏渲染 1.5s 起步，采集 40 个 chunk 要分钟级。
3. **不可控**：页面 JS 报错就整条链挂掉，拿不到任何东西。

所以改成**纯静态字节分析**：首页 HTML → 构建清单 → 递归 chunk → 正则抽取。
40 个 chunk 通常 3~8 秒，失败也只是"少几段"，不会全挂。
真需要运行时信息（localStorage、执行后 DOM）时另走 `browse`，两个工具分工明确。

## 3. 采集链怎么走（这是 ARTEX 最值钱的一点）

```
entry HTML
  ├─ <script src> / <link href=*.js>          ← 首屏直接引的
  └─ 构建清单探测（命中才用）
       /asset-manifest.json      (CRA)
       /manifest.json            (通用)
       /.vite/manifest.json      (Vite)
       /build-manifest.json      (老 CRA)
       /static/js/manifest.json  (webpack)
  → 队列里每个 chunk 再抽 "xxx.js" 字面量，继续排（动态 import / chunk map）
  → 上限 max_chunks（默认 40，钳到 5~120）
```

只解析 HTML 里那几个 script 是不够的：真实后台首页往往只引 `runtime.js`，
业务代码在十几个懒加载 chunk 里。**不追清单 = 只看到登录页**。

## 4. 抽取规则（以及与噪声的斗争）

| 类别 | 规则 | 过滤 |
| --- | --- | --- |
| 路径字面量 | 引号内 `/[a-z0-9_\-/]{2,60}(\?...)?` | 去掉 `/static/` 这类纯目录前缀 |
| 路由 | `path / link / url: '/xxx'` | — |
| 权限码 | ①`code / perm / permission / acl / key / role: '...'` ②`permission: [...]` 数组 ③`v-hasPermi` ④任意 `a:b:c` 冒号式 | 去占位字面量（undefined/null/string…）、路径、`.js`、`hh:mm:ss`、`mime/type` |
| 硬编码凭据 | `api[_-]?key / secret / token / password / accessKey: '...'` | 长度 ≥8，排除占位符 |

实测踩到的两个坑：

- `apiKey: 'AKIA...'` 会被"权限码①"同时命中 → 权限点列表里出现一串 AWS Key。
  修法：凭据先算，权限码里**剔掉**出现在凭据集合里的值。
- `var p="/static/"` 是路径前缀不是端点。修法：`/单词/` 单段尾斜杠一律丢。

这两个都是我在本地假 SPA 上跑出来的，不是想出来的——所以补了回归测试。

## 5. 回归测试（新增 5 条，总数 181 → 186）

`tests/test_frontend_recon.py`：本地起一个假 SPA（`ThreadingHTTPServer` + tmp 目录），
铺三件东西：`runtime.js` 引 chunk、`asset-manifest.json` 列全量 chunk、
两个 chunk 里分别放路由 / 大写权限码 / 冒号权限码 / `v-hasPermi` / 硬编码 Key / 接口字面量。

断言：

1. 三个 chunk 都拉到了，两个 chunk 的接口都在输出里；
2. 权限码两种命名都识别，凭据单独成段；
3. `/static/` 被过滤，凭据不出现在权限点段里；
4. `perm_tree` 按前缀分组（`SYS:` / `system:`）；
5. 空 url 返回 `ERROR`，意图裁剪能各自命中对应工具。

**全部不依赖外网**，跑 1.5 秒。

## 6. `mcp-playbook` 为什么值得写

QSight 本来就有 MCP 支持（`ToolContext.mcp_servers` + `_mcp_tools()`，工具名 `mcp_<server>_<tool>`），
但**模型拿到一堆 MCP 工具时没有任何纪律**：会拿项目中文名当 ID、会为了数总数翻 20 页、会在错误对象上建任务。

从 scopesentry 指南里提炼出四条可迁移的纪律：

1. **用 ID，不用名字**（`filter.project` 必须是 ObjectID）；
2. **要总数用 count，不翻页数**；
3. **先缩范围再查**，条件从窄到宽；
4. **写操作前先读**（先 `get_` 确认，再 `update_`）。

再加一张失败判读表（空数组 / 400 / 401 / 超时 / 工具不存在 → 各自下一步），
把"平台返回空 = 没数据"这种误判挡在源头。
文档保持产品无关，任何 MCP 服务器都能套。

## 7. 验证

```bash
python -m pytest -q                     # 186 passed
python -m pytest tests/test_frontend_recon.py -q   # 5 passed / 1.5s
```

技能清单（`S.list_skills(data)`）现有 7 个：
`api-recon`、`frontend-recon`、`mcp-playbook`、`playwright-cli`、
`sapper-doctrine`（always）、`tech-stack-playbooks`、`web-exploit-patterns`。

## 8. 下一步可借但还没借的

| ARTEX 里还有什么 | 是否值得 |
| --- | --- |
| `runtime_harvest.js`（运行时 hook fetch/XHR，记录真实请求） | 值得，但要依赖 node，先看 `browse` 用量够不够 |
| `spider_mpa.py`（传统多页站爬虫） | 中等，QSight 的 `http_scan` 已覆盖大半 |
| `package-lock.json`（依赖版本 → 前端框架版本指纹） | 值得，成本低：从 chunk 里抽 `react@18.2.0` / `vue@2.6` 字样 |
| `extract_route_map.py` | 已由 `perm_tree` 覆盖 |
