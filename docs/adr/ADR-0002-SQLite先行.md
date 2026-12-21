# ADR-0002 · v0.1 用 SQLite，v0.2 切换 PostgreSQL

- 状态：已采纳
- 相关：docs/03、docs/18

## 背景

上游依赖 PostgreSQL（63 表、jsonb、数组、部分索引）。QSight v0.1 需要“克隆就能跑、无外部依赖”。

## 决策

- v0.1：SQLite（`data/qsight.db`）+ `langgraph-checkpoint-sqlite`；
- 表**字段名与上游一致**（`exploration_nodes/edges/anchors`、`assets`、`findings`、`activity`）；
- 存储通过 `Store` 类封装，业务层不写 SQL；
- v0.2：`asyncpg` 实现同接口 + Alembic 迁移 + `AsyncPostgresSaver`。

## 后果

- 好处：零依赖、单文件备份、测试快（57 用例 4 秒）；
- 代价：`jsonb`/数组/部分索引用 TEXT + 应用层处理；单写者（写锁）；
- 迁移风险受控：接口稳定、字段同名、导入脚本可复用。
