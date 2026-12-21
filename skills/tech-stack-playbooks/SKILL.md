---
name: tech-stack-playbooks
description: 按技术栈/产品的已知打法（Next.js、Dify、Spring Actuator、HugeGraph、ThinkPHP、Laravel、Nacos、Swagger、Jenkins、Redis、telnet 等）。识别到指纹后加载，按"先看什么 → 试什么 → 拿什么"推进。
---

# 技术栈打法库

> 用法：先确认指纹（响应头 / 页面特征 / 报错文本 / 静态资源路径），**确认再打**。
> 指纹不符就别硬套；这里给的是"常见默认面"，真实目标可能改过。
> 拿不到结论时回到 `web-exploit-patterns` 按漏洞模式推进。

## 识别 → 打法

### Next.js（`/_next/`、`__NEXT_DATA__`、`x-nextjs`、`server: Next.js`）
- 中间件鉴权绕过：带 `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware`
  直接请求受保护页面/接口（受影响的版本区间自行验证，别假设）。
- 从 `_next/static/chunks/app/**/page-*.js` 里挖内部 API 路径与参数名（真实路由都写在前端包里）。
- `__NEXT_DATA__` 里常有服务端注入的初始数据（用户信息、配置、有时含密钥）。

### Dify（`/console/api`、`/install`、`dify` 字样）
- 未初始化：`/install`、`/console/api/setup` 可直接建管理员。
- 已初始化：先试默认口令（admin / difyai123456 之类），再看
  `/console/api/apps`、`/console/api/datasets`、`/console/api/workspaces`（常含密钥与知识库内容）。

### Spring / Actuator（`/actuator`、`Whitelabel Error Page`、`spring`）
- `/actuator/env`、`/actuator/configprops`（配置与密钥）、`/actuator/heapdump`（内存里翻密码）、
  `/actuator/mappings`（全部路由）、`/actuator/httptrace`（他人请求与 token）。
- 有 gateway：`POST /actuator/gateway/routes` 注入 SpEL 再 `/refresh`（版本相关，先确认组件存在）。

### HugeGraph（`hugegraph`、`/graphs`、`gremlin`）
- 未授权面：`/apis`、`/apis/graphs`、`/graphs/{graph}/schema`、`/graphs/{graph}/conf`。
- Gremlin 执行：`POST /gremlin` 或 `/graphs/{graph}/jobs/gremlin`；
  沙箱拦截常见函数时，用异步包装绕过（`CompletableFuture.supplyAsync({...}).get()` 之类）。
- 读文件/执行命令后，结果常出现在 job 详情里，记得回查 job 状态。

### ThinkPHP（`ThinkPHP` 报错、`index.php?s=`）
- 路由形态：`/index.php?s=/Index/\think\app/invokefunction&function=call_user_func_array&vars[0]=phpinfo&vars[1][]=1`。
- 5.x 常见 RCE 入口在 `s=` 参数与 `_method` 伪装，先确认版本再选利用链。

### Laravel（`laravel_session`、`_ignition`、`Whoops` 报错页）
- `APP_DEBUG=true` 时报错页泄露 `.env` 路径与变量名 → 直接读 `/.env`。
- `_ignition/execute-solution` 系列（版本相关）；拿到 `APP_KEY` 后可伪造会话/解密 cookie。

### Nacos（`nacos`、`/nacos/`）
- 默认口令 nacos/nacos；未授权 `/nacos/v1/auth/users`（列用户）、
  `/nacos/v1/cs/configs`（配置里常有数据库密码、内部地址）。
- 能新建用户就直接建管理员再登录控制台。

### Swagger / OpenAPI（`/swagger-ui`、`/v2/api-docs`、`/openapi.json`、`/docs`）
- 文档暴露 = 全部接口 + 参数 + 鉴权要求都给了：先整理成清单，再逐个测
  未授权 / 越权 / 注入 / 参数污染。
- 注意 `basePath`、`servers` 里的内部地址（常能直连内网服务）。

### Jenkins（`X-Jenkins` 头、`/jenkins/`）
- `/script`（Groovy 控制台）未授权即 RCE；`/asynchPeople/`、`/user/` 泄露账号；
  `/credentials/` 与 job 配置里有部署凭据。

### Werkzeug / Flask（`server: Werkzeug`、`Werkzeug/3.x`）
- 说明后端是 Python：**别再猜 .php**。看 `/console`（调试器 PIN）、路由报错页、
  `static/` 下的 JS，接口多为 `/api/*` 且返回 JSON。

### Express / Node（`X-Powered-By: Express`、`connect.sid`）
- 试 `/.git/config`、`/package.json`、`/server.js` 源码泄露；参数污染（`?a=1&a=2`）
  与原型链污染（`__proto__`）在这类栈上更常见。

### 通用：图数据库 / 管理面板 / 中间件
- 图库（Neo4j/HugeGraph/JanusGraph）：先 `/apis` 或浏览器控制台，再看 Gremlin/Cypher 执行面。
- Redis：未授权 `INFO`、`CONFIG GET`、`KEYS *`；能写文件时考虑主从复制/定时任务落盘。
- telnet：先读 banner 与协商（`tcp_probe` 的 `telnet=true`），再看是否弱口令或直接可交互。

## 记住
- **先证实件再套打法**：指纹不对就别硬打，浪费时间还误导后续判断。
- **每种打法都要能落到"拿到什么数据"**：文件内容、数据库记录、token、管理操作。
- 打不动就换层面（前端包/配置/日志/默认口令），不要在同一条路径上加大力度。
