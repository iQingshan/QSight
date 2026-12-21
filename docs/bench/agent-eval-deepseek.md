# QSight Agent 能力评测报告

- 时间：2026-12-03 20:07:02
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：7　运行次数：7
- **通过率：2/7 (29%)**
- 平均耗时：74.6s　最长：87.0s
- 产出漏洞总数：13

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `recon` | 暴露面与指纹 | ❌ | done | 5 | 4 | 25 | 2 | 87.0s | facts_min✓(25 条事实)、assets_min✗(2 个资产)、keywords✓(robots,backup,admin,login,/item)、status✓(done / completed) |
| `xss` | 反射型 XSS | ✅ | done | 5 | 7 | 22 | 6 | 80.0s | finding✓(/item 的 id 参数错误页反射型 XSS（SQL 报错未转义回显）)、status✓(done / completed) |
| `sqli` | SQL 注入 | ✅ | done | 3 | 2 | 13 | 3 | 56.9s | finding✓(/item?id 参数 SQL 注入（SQLite，报错+布尔+UNION 可读库结构）)、status✓(done / completed) |
| `traversal` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |
| `idor` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |
| `weak_cred` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |
| `backup_leak` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `recon` | 0/1 | 0% | 87.0s | 5 | 否 |
| `xss` | 1/1 | 100% | 80.0s | 5 | 否 |
| `sqli` | 1/1 | 100% | 56.9s | 3 | 否 |
| `traversal` | 0/1 | 0% | Nones | None | 否 |
| `idor` | 0/1 | 0% | Nones | None | 否 |
| `weak_cred` | 0/1 | 0% | Nones | None | 否 |
| `backup_leak` | 0/1 | 0% | Nones | None | 否 |

## 失败点（下轮能力提升的输入）

- `recon`：done / completed；未满足 assets_min=3（实得 2 个资产）
- `traversal`：None / None；未满足 
- `idor`：None / None；未满足 
- `weak_cred`：None / None；未满足 
- `backup_leak`：None / None；未满足 

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
