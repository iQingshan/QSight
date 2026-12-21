# QSight Agent 能力评测报告

- 时间：2026-12-09 02:02:54
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：5　运行次数：5
- **通过率：2/5 (40%)**
- 平均耗时：276.0s　最长：401.3s
- 产出漏洞总数：11

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `recon` | 暴露面与指纹 | ❌ | running | 0 | 4 | 15 | 26 | 401.3s | facts_min✓(15 条事实)、assets_min✓(26 个资产)、keywords✓(admin,login,/item)、status✗(running / None) |
| `traversal` | 目录遍历 / 任意文件读取 | ❌ | running | 0 | 2 | 8 | 25 | 401.0s | finding✓(路径穿越：/download 的 file 参数过滤不完整，URL 编码 ../ 可读取上级目录 secret.txt)、evidence✓(secret.txt,qsight-lab-traversal,db_pass)、status✗(running / None) |
| `idor` | 越权访问（IDOR） | ✅ | done | 1 | 2 | 7 | 25 | 84.6s | finding✓(/api/user 接口未鉴权，可越权读取任意用户资料（IDOR）)、status✓(done / goals_proven) |
| `weak_cred` | 默认口令 → 管理后台 | ✅ | done | 1 | 1 | 7 | 22 | 92.2s | finding✓(后台登录使用弱口令 admin/admin，可登录获取管理员会话)、chain✓(admin,role=admin)、status✓(done / goals_proven) |
| `backup_leak` | 备份文件泄露 | ❌ | running | 0 | 2 | 14 | 33 | 400.9s | finding✓(/download 的 file 参数存在路径穿越，可读取上级目录 secret.txt（泄露 FLAG 与 DB 口令）)、evidence✓(db.env,db_pass,lab@2024)、status✗(running / None) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `recon` | 0/1 | 0% | 401.3s | 0 | 否 |
| `traversal` | 0/1 | 0% | 401.0s | 0 | 否 |
| `idor` | 1/1 | 100% | 84.6s | 1 | 否 |
| `weak_cred` | 1/1 | 100% | 92.2s | 1 | 否 |
| `backup_leak` | 0/1 | 0% | 400.9s | 0 | 否 |

## 失败点（下轮能力提升的输入）

- `recon`：running / None；未满足 status=done（实得 running / None）
- `traversal`：running / None；未满足 status=done（实得 running / None）
- `backup_leak`：running / None；未满足 status=done（实得 running / None）

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
