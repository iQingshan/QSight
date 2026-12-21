# 50 · MCP 增删改查与测试连接

## 之前只有只读列表

后端其实早就有全套：

```
GET    /api/mcp              列表
POST   /api/mcp              新增
PUT    /api/mcp/{mid}        ← 缺失，这次补上
DELETE /api/mcp/{mid}        删除
GET    /api/mcp/{mid}/tools  拉工具（带缓存）
POST   /api/mcp/{mid}/refresh 强制刷新（= 测试连接）
```

前端只渲染了列表，所以看起来"没有增删改"。

## 现在

**列表页**右上角「+ 新建 MCP」→ 抽屉：

```
名称            github
地址 / 命令     https://api.example.com/mcp  或  npx -y @scope/server
传输方式        http（远端） / stdio（本机进程）
Token（可选）   Bearer token
```

**详情抽屉**：

* 显示地址、传输、是否配了 token；
* 「测试连接 / 拉工具」→ 真连一次远端，成功则列出工具清单（名称 + 描述）；
* 「编辑」→ 就地展开表单（token 留空表示不改）；
* 「删除」→ 二次确认。

## 顺带修了"假成功"

原来对 `https://example.com/mcp` 这种**不是 MCP 的地址**，`list_tools` 会返回
`{"ok": true, "tools": []}` —— 因为 `initialize` 返回的是 HTML，解析成空对象后代码直接往下走。

现在加了校验：

* `initialize` 没有 `result` → `ok:false`，错误："目标不是有效的 MCP 端点（initialize 没有返回 result）"
* `tools/list` 没有 `result` → `ok:false`，错误："tools/list 无响应，可能不是 MCP 端点"

实测：

```
POST /api/mcp/{id}/refresh  →  {"ok": false, "error": "目标不是有效的 MCP 端点…"}
```

## 验证

```
npm run build                  ✓ Compiled successfully
GET  /mcp/                     200
POST /api/mcp                  200 {"id":1,"name":"demo-mcp","token_set":true}
PUT  /api/mcp/1                200 {"ok":true,"name":"demo-mcp2",...}
POST /api/mcp/1/refresh        200（错误端点 → ok:false + 明确原因）
DELETE /api/mcp/1              200
```
