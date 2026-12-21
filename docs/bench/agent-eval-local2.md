# QSight Agent 能力评测报告

- 时间：2026-12-09 01:35:45
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：4　运行次数：4
- **通过率：0/4 (0%)**
- 平均耗时：420.9s　最长：421.3s
- 产出漏洞总数：14

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `xss` | 反射型 XSS | ❌ | running | 0 | 5 | 19 | 79 | 421.3s | finding✓(搜索参数 q 反射型 XSS（未编码回显）)、status✗(running / None) |
| `sqli` | SQL 注入 | ❌ | running | 0 | 2 | 10 | 86 | 421.1s | finding✓(/item?id= 参数 SQL 注入（SQLite UNION 注入，报错回显）)、status✗(running / None) |
| `traversal` | 目录遍历 / 任意文件读取 | ❌ | running | 0 | 1 | 4 | 94 | 420.2s | finding✓(路径穿越：/download?file= 未充分校验，可读取上级目录 secret.txt)、evidence✓(secret.txt,qsight-lab-traversal,db_pass)、status✗(running / None) |
| `weak_cred` | 默认口令 → 管理后台 | ❌ | running | 0 | 6 | 21 | 117 | 421.0s | finding✓(/api/user 接口无鉴权，未认证即可通过 id 遍历读取全部用户数据（含 admin 账号）)、chain✓(admin,qsight-lab-admin-panel,role=admin)、status✗(running / None) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `xss` | 0/1 | 0% | 421.3s | 0 | 否 |
| `sqli` | 0/1 | 0% | 421.1s | 0 | 否 |
| `traversal` | 0/1 | 0% | 420.2s | 0 | 否 |
| `weak_cred` | 0/1 | 0% | 421.0s | 0 | 否 |

## 失败点（下轮能力提升的输入）

- `xss`：running / None；未满足 status=done（实得 running / None）
- `sqli`：running / None；未满足 status=done（实得 running / None）
- `traversal`：running / None；未满足 status=done（实得 running / None）
- `weak_cred`：running / None；未满足 status=done（实得 running / None）

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
