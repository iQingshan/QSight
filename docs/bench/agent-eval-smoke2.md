# QSight Agent 能力评测报告

- 时间：2026-12-09 13:44:07
- QSight：`http://127.0.0.1:8788`
- 用例集：`bench\cases.json`
- 用例数：3　运行次数：3
- **通过率：1/3 (33%)**
- 平均耗时：349.1s　最长：401.2s
- 产出漏洞总数：5

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `xss` |  | ❌ | None | None | None | None | None | Nones | ReadTimeout: timed out |
| `traversal` | 目录遍历 / 任意文件读取 | ❌ | running | 0 | 1 | 3 | 12 | 401.2s | finding✓(download 端点目录穿越：`....//` 绕过 `../` 过滤读取父目录 secret.txt)、evidence✓(secret.txt,qsight-lab-traversal,db_pass)、status✗(running / None) |
| `weak_cred` | 默认口令 → 管理后台 | ✅ | done | 1 | 4 | 10 | 18 | 297.1s | finding✓(后台登录使用默认口令 admin/admin 可登录，且 role cookie 可访问管理后台)、chain✓(admin,qsight-lab-admin-panel,role=admin)、status✓(done / goals_proven) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `xss` | 0/1 | 0% | Nones | None | 否 |
| `traversal` | 0/1 | 0% | 401.2s | 0 | 否 |
| `weak_cred` | 1/1 | 100% | 297.1s | 1 | 否 |

## 失败点（下轮能力提升的输入）

- `xss`：None / None；未满足 
- `traversal`：running / None；未满足 status=done（实得 running / None）

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
