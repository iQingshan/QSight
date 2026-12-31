---
name: multi-tenant-sql
description: 多租户与 Presto/SQL 查询隔离清单：定位租户边界与查询上下文，跨身份/跨租户比对，检查过滤条件与元数据泄露。
---

# 多租户 SQL / Presto 隔离

适用：多租户/工作区/数据集隔离、Presto/Trino/Hive 查询、报表/BI/SQL 编辑器/导出。目标多是**租户边界绕过与过滤条件缺失**，而不是通用报错注入。

## 0. 定位租户边界与查询面
- [ ] 租户 id 从哪来：JWT/session 声明、header、子域、路径、body 字段、cookie；服务端是只从 token 取，还是接受客户端值。
- [ ] 找查询入口：SQL/查询编辑器、报表、数据集列表、导出、搜索、保存的查询；读文档/JS/源码找参数（`query`、`sql`、`dataset`、`catalog`、`schema`、`filter`、`sort`、`limit`）。
- [ ] 读实现/配置：租户过滤在 SQL 拼接、视图、RLS、catalog/schema 隔离还是应用层过滤；有没有可注入的字符串拼接点。
- [ ] 列自身可见数据做基线：数据集/表/行数/样本；区分全局系统表与租户表。

## 1. 隔离测试（先语义，后注入）
- [ ] 两账号两租户：用 A 的会话请求 B 的数据集/对象 id、把 tenant/workspace 字段改成 B、换 header/子域；回读内容与行数，不能只看状态码。
- [ ] 列表/搜索/导出/统计接口逐一测：过滤条件是否只在 UI 生效；分页、排序、导出是否泄露他租户行。
- [ ] 若接受 SQL：先 `SELECT ... LIMIT 1` 一类无害查询确认可执行；查 `SHOW CATALOGS`、`SHOW SCHEMAS`、`SHOW TABLES`、`information_schema.tables`/`columns` 了解可达范围（Presto/Trino 的 catalog.schema.table、system.metadata）。
- [ ] 检查租户谓词如何拼：注释掉 `WHERE tenant_id=...`、重复/污染参数、filter 对象数组、排序/投影字段注入、数据集 id 替换、join 视图；一次只改一个点。
- [ ] 常见逃逸方向：子查询/UNION 读他租户表、跨 catalog join、`information_schema` 枚举、视图 definer、RLS 是否按当前 session 生效、缓存/导出任务是否复用他人结果。
- [ ] Presto/Trino 注意：一般禁多语句；重点看语句内的子查询/UNION/函数/元数据；报错中的 catalog/schema/列名是下一步线索。
- [ ] 权限边界：只读账号 vs 管理接口 vs 数据集 owner；创建/写入/删除仅在授权测试数据上做。

## 2. 从元数据到目标
- [ ] 枚举到的 catalog/schema/table/列名 → 找敏感表（凭据、配置、审计、目标数据）；先 `COUNT`/`LIMIT` 小样本，再取目标行。
- [ ] 把越权查询与合法查询放同一证据里：租户 A 身份、查询语句、返回 B 的行；记录过滤条件差。
- [ ] 若 SQL 不可直接改，试语义层：filter/group/sort/fields、关联数据集、快照/报表参数、导出任务的目标 id。

## 3. 证据与收口
- [ ] 证据：请求/查询原文、租户上下文来源、返回行（脱敏到必要）、两身份对照；`record_fact`/`report_finding` 落盘。
- [ ] 避免大查询/笛卡尔积/全表扫描拖垮目标；始终 `LIMIT` 并设超时。
- [ ] 仅凭"换 header 返回 200"或"UI 不显示"不算隔离绕过；必须看到他人数据或状态影响。

## 工具映射
- `http_request`、`probe_matrix`、`probe_api`、`sqlmap_scan`（仅参数化注入场景）、`bash`（本地拼查询/编码）、`record_fact`、`report_finding`。
