# QSight Agent 能力评测报告

- 时间：2026-12-09 13:28:10
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：2　运行次数：2
- **通过率：1/2 (50%)**
- 平均耗时：233.8s　最长：400.0s
- 产出漏洞总数：4

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `xss` | 反射型 XSS | ✅ | done | 1 | 1 | 4 | 13 | 67.5s | finding✓(搜索参数 q 反射型 XSS（未对用户输入做 HTML 转义）)、status✓(done / goals_proven) |
| `weak_cred` | 默认口令 → 管理后台 | ❌ | running | 0 | 3 | 10 | 18 | 400.0s | finding✓(登录页默认口令 admin/admin 可登录后台并访问 /admin 管理面板)、chain✓(admin,role=admin)、status✗(running / None) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `xss` | 1/1 | 100% | 67.5s | 1 | 否 |
| `weak_cred` | 0/1 | 0% | 400.0s | 0 | 否 |

## 失败点（下轮能力提升的输入）

- `weak_cred`：running / None；未满足 status=done（实得 running / None）

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
