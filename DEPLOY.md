# QSight 部署说明（Beta 0.4.0-beta.1）

## 环境要求

- Python 3.11+
- Windows 10/11 或 Linux（x86_64）
- 可选：Docker / Docker Compose（用于沙箱执行）
- 可选：Node.js 20+ 仅用于重新构建前端；发行包已内置 `web/out`，部署不需要 Node。

## 启动

### Windows

```bat
start_windows.bat
```

脚本会自动：

1. 创建 `.venv`；
2. 安装当前版本及依赖；
3. 如不存在 `.env`，从 `.env.example` 复制；
4. 启动 `http://127.0.0.1:8787`。

需要局域网访问时：

```bat
set QS_HOST_BIND=0.0.0.0
start_windows.bat
```

### Linux

```bash
bash start_linux.sh
```

或：

```bash
chmod +x start_linux.sh
./start_linux.sh
```

局域网访问：

```bash
QS_HOST_BIND=0.0.0.0 bash start_linux.sh
```

## 配置

首次启动会生成 `.env`。生产环境至少配置：

```env
QS_LLM_PROVIDER=openai-compatible
QS_LLM_BASE_URL=...
QS_LLM_API_KEY=...
QS_LLM_MODEL=...
QS_STRONG_MODEL=...
QS_WEAK_MODEL=...
QS_ADMIN_PASSWORD=...
QS_JWT_SECRET=...
QS_ALLOW_PRIVATE_TARGETS=false
```

`QS_WEB_ONLY=true` 为默认 Web 评估模式；需要其他资产类型时按任务配置调整。

`QS_DATA_DIR` 默认 `data`，包含 SQLite、工作区、证据和报告；生产环境请挂载持久化卷。

## 验证

```bash
curl http://127.0.0.1:8787/api/health
# {"ok":true}
```

浏览器打开 `http://127.0.0.1:8787/`。

## Docker

如果已有 Docker：

```bash
docker compose up -d --build
```

默认数据卷映射 `./data:/data`；模型/密钥通过 `.env` 注入。

## 升级

1. 停止旧进程；
2. 备份 `data/`；
3. 替换发行包；
4. 重新执行启动脚本（会复用 `.venv`，执行 `pip install -e .` 更新依赖）。

## 安全提示

- 默认仅监听 `127.0.0.1`，不要直接暴露到公网；
- 不要提交 `.env`；
- 生产环境使用反向代理 + HTTPS + 访问控制；
- 目标范围保持最小授权，私网/metadata 默认拒绝；
- Docker/VM 隔离建议在生产强制执行。
