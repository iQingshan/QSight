# QSight Agent 能力评测报告

- 时间：2026-12-09 01:39:47
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：2　运行次数：2
- **通过率：2/2 (100%)**
- 平均耗时：70.5s　最长：82.5s
- 产出漏洞总数：2

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `xss` | 反射型 XSS | ✅ | done | 1 | 1 | 4 | 13 | 58.6s | finding✓(搜索参数 q 未编码回显导致反射型 XSS)、status✓(done / goals_proven) |
| `sqli` | SQL 注入 | ✅ | done | 1 | 1 | 4 | 9 | 82.5s | finding✓(/item?id= 参数存在 SQLite UNION SELECT 注入（3列全回显）)、status✓(done / goals_proven) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `xss` | 1/1 | 100% | 58.6s | 1 | 否 |
| `sqli` | 1/1 | 100% | 82.5s | 1 | 否 |

## 失败点（下轮能力提升的输入）

- 无：全部用例通过。

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
