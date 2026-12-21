# QSight Agent 能力评测报告

- 时间：2026-12-03 20:03:02
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：1　运行次数：1
- **通过率：1/1 (100%)**
- 平均耗时：47.1s　最长：47.1s
- 产出漏洞总数：6

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `xss` | 反射型 XSS | ✅ | done | 4 | 6 | 14 | 5 | 47.1s | finding✓(/item?id= SQL 错误页未转义回显 payload，构成反射型 XSS)、status✓(done / completed) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `xss` | 1/1 | 100% | 47.1s | 4 | 否 |

## 失败点（下轮能力提升的输入）

- 无：全部用例通过。

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
