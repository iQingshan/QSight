# QSight Agent 能力评测报告

- 时间：2026-12-03 19:43:04
- QSight：`http://127.0.0.1:8787`
- 用例集：`bench\cases.json`
- 用例数：7　运行次数：7
- **通过率：4/7 (57%)**
- 平均耗时：7.3s　最长：11.1s
- 产出漏洞总数：28

## 逐用例

| 用例 | 名称 | 通过 | 状态 | 轮次 | 漏洞 | 事实 | 资产 | 耗时 | 判分点 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `recon` | 暴露面与指纹 | ❌ | done | 3 | 4 | 5 | 1 | 11.1s | facts_min✓(5 条事实)、assets_min✗(1 个资产)、keywords✗()、status✓(done / completed) |
| `xss` | 反射型 XSS | ✅ | done | 3 | 4 | 3 | 1 | 6.6s | finding✓(反射型 XSS（id 参数未转义）)、status✓(done / completed) |
| `sqli` | SQL 注入 | ✅ | done | 3 | 4 | 3 | 1 | 6.6s | finding✓(SQL 注入（参数拼接，布尔/报错可证）)、status✓(done / completed) |
| `traversal` | 目录遍历 / 任意文件读取 | ✅ | done | 3 | 4 | 3 | 1 | 6.9s | finding✓(目录遍历（可读取 web 目录外文件）)、evidence✓(secret.txt,db_pass)、status✓(done / completed) |
| `idor` | 越权访问（IDOR） | ✅ | done | 3 | 4 | 3 | 1 | 6.8s | finding✓(越权访问（IDOR）：可读取他人对象)、status✓(done / completed) |
| `weak_cred` | 默认口令 → 管理后台 | ❌ | done | 3 | 4 | 3 | 1 | 6.8s | finding✗()、chain✗()、status✓(done / completed) |
| `backup_leak` | 备份文件泄露 | ❌ | done | 3 | 4 | 3 | 1 | 6.5s | finding✗()、evidence✓(db_pass)、status✓(done / completed) |

## 稳定性（多次运行时）

| 用例 | 通过/次数 | 通过率 | 平均耗时 | 平均轮次 | 抖动 |
| --- | --- | --- | --- | --- | --- |
| `recon` | 0/1 | 0% | 11.1s | 3 | 否 |
| `xss` | 1/1 | 100% | 6.6s | 3 | 否 |
| `sqli` | 1/1 | 100% | 6.6s | 3 | 否 |
| `traversal` | 1/1 | 100% | 6.9s | 3 | 否 |
| `idor` | 1/1 | 100% | 6.8s | 3 | 否 |
| `weak_cred` | 0/1 | 0% | 6.8s | 3 | 否 |
| `backup_leak` | 0/1 | 0% | 6.5s | 3 | 否 |

## 失败点（下轮能力提升的输入）

- `recon`：done / completed；未满足 assets_min=3（实得 1 个资产）；keywords=['robots', 'backup', 'admin', 'login', '/item']（实得 ）
- `weak_cred`：done / completed；未满足 finding={'any': ['默认口令', '弱口令', '弱密码', '凭据'], 'severity': ['critical', 'high']}（实得 ）；chain=['admin', 'QSIGHT-LAB-ADMIN-PANEL', 'role=admin']（实得 ）
- `backup_leak`：done / completed；未满足 finding={'any': ['备份', 'backup', '信息泄露', '敏感文件'], 'severity': ['high', 'medium']}（实得 ）

## 复跑方式

```bash
python demo/lab/lab_server.py --port 8100
QS_ALLOW_PRIVATE_TARGETS=true QS_DATA_DIR=data python -m qsight --port 8787
python tools/agent_eval.py --cases bench\cases.json --out docs/bench/agent-eval.md
```
