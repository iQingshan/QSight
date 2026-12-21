# QSight Agent 能力评测报告

- 时间：2026-12-09 02:08:55
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：3　运行次数：3
- **通过率：0/3 (0%)**
- 平均耗时：Nones　最长：Nones
- 产出漏洞总数：0

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `recon` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |
| `traversal` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |
| `backup_leak` |  | ❌ | None | None | None | None | None | Nones | ConnectError: [WinError 10061] 由于目标计算机积极拒绝，无法连接。 |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `recon` | 0/1 | 0% | Nones | None | 否 |
| `traversal` | 0/1 | 0% | Nones | None | 否 |
| `backup_leak` | 0/1 | 0% | Nones | None | 否 |

## 失败点（下轮能力提升的输入）

- `recon`：None / None；未满足 
- `traversal`：None / None；未满足 
- `backup_leak`：None / None；未满足 

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
