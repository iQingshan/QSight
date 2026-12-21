# 09 · LLM 接入与路由

> **实现状态**：provider 适配 + `llm_profiles` 路由已实现（含 mock）；failover 链、用量回调、OTel 为 v0.2 目标。

---

## 1. Provider 适配矩阵

| Provider | LangChain 集成 | 用途 | 注意 |
| --- | --- | --- | --- |
| Anthropic | `langchain-anthropic`（`ChatAnthropic`） | 主力 | 支持 `thinking`、`cache_control`（prompt caching 省 90% system 成本） |
| OpenAI | `langchain-openai`（`ChatOpenAI`） | 主力 | `responses` API 与 `chat.completions` 需分别适配；`reasoning_effort` |
| Gemini | `langchain-google-genai` | 备选 | 函数调用格式差异（`MALFORMED_FUNCTION_CALL` 要单独归类） |
| DeepSeek | `ChatOpenAI(base_url=...)` 兼容 | 备选 | 搜索 API 单独封装（`deepseek_search`） |
| OpenAI 兼容（自建/vLLM/OneAPI） | `ChatOpenAI` | 企业内网 | 不支持 tool calling 的模型必须显式禁用工具 |
| 本地（Ollama） | `langchain-ollama` | 开发 | 不保证工具调用质量，仅调试 |

```python
# qsight/llm/providers.py
def build_model(profile: LlmProfile) -> BaseChatModel:
    match profile.provider:
        case "anthropic":
            return ChatAnthropic(model=profile.model, api_key=profile.api_key,
                                 base_url=profile.base_url, temperature=profile.temperature,
                                 max_tokens=profile.max_tokens, timeout=profile.timeout_s,
                                 max_retries=0)          # 重试统一放 tenacity，避免双层重试放大
        case "openai" | "deepseek" | "openai-compatible":
            return ChatOpenAI(model=profile.model, api_key=profile.api_key,
                              base_url=profile.base_url, temperature=profile.temperature,
                              max_tokens=profile.max_tokens, timeout=profile.timeout_s,
                              max_retries=0)
        case "gemini":
            return ChatGoogleGenerativeAI(model=profile.model, google_api_key=profile.api_key, ...)
        case _:
            raise ValueError(f"unknown provider {profile.provider}")
```

> **双层重试是事故源**：SDK 自带重试 + 我们的 tenacity 重试会在 429 时打出 12 倍请求量。所有 provider 客户端一律 `max_retries=0`，重试策略集中一处。

---

## 2. Profile / 路由 / failover

### 2.1 数据

| 表 | 关键字段 |
| --- | --- |
| `llm_profiles` | `name, provider, model, base_url, api_key(加密), temperature, max_tokens, timeout_s, max_concurrency, role(main/worker/planner/summarizer/judge), enabled` |
| `llm_profile_health` | `profile_id, ok, latency_ms, error_code, checked_at` |
| `task_llm_profiles` | `task_id, slot(planner/worker/main), chain(jsonb)` — 任务级 failover 链 |
| `llm_records` | `id, task_id, intent_id, agent, profile_id, model, request(jsonb), response(jsonb), usage, latency_ms, ok, error` |

### 2.2 解析顺序（对齐 `server/task_llm.go`）

```
任务槽位链（task_llm_profiles.chain）
  └─ 无 → 全局激活 profile（settings.llm_active）
       └─ 无 → 环境变量（QS_LLM_PROVIDER/MODEL/BASE_URL + ANTHROPIC_API_KEY/OPENAI_API_KEY）
            └─ 无 → 任务保持 queued，UI 显示“未配置模型”
```

### 2.3 failover 语义（必须精确复刻）

| 错误 | 行为 |
| --- | --- |
| 429 / 5xx / 超时 | 同 profile 重试 4 次（1/2/4/8s，带 jitter）→ 仍失败则**切下一个 profile**，从当前步继续 |
| `insufficient_quota` / `billing_not_active` | **不重试**，直接切 profile；**不重放整条意图**（已经产生的部分输出与 token 已计费） |
| 上下文超长 | 触发压缩 → 同 profile 重试一次 → 仍失败则截断后重试 |
| 内容审核拒绝 | 记录并结束该意图（`blocked`），不切 profile（换模型也一样） |
| 认证失败 | 标记 profile 不健康，切下一个 |

```python
RETRYABLE = (RateLimitError, APITimeoutError, APIConnectionError, InternalServerError)

@retry(retry=retry_if_exception_type(RETRYABLE),
       wait=wait_exponential_jitter(initial=1, max=16),
       stop=stop_after_attempt(4), reraise=True)
async def call_model(model, messages, **kw): ...
```

`model_error` 的引擎级重试（对齐 Go 版 `modelErrorRetries=2`，间隔 3s）放在 `TaskRunner`（图执行层）：捕获 `ModelError` → 退避 → 重跑整条意图（因为此时 LLM 层已无部分状态）。

---

## 3. 流式

| 场景 | 方式 |
| --- | --- |
| mainagent 对话 | `graph.astream(..., stream_mode=["messages", "updates", "custom"])` → SSE `delta` 事件 |
| planner / worker | 不流式给用户，但 `stream_mode="custom"` 把 `get_stream_writer()` 的进度写进活动流 |
| 工具进度 | 工具内部 `writer({"type": "tool_progress", ...})` → 前端活动流实时显示 |

```python
async for chunk in graph.astream(inputs, cfg, stream_mode=["messages", "updates", "custom"]):
    mode, payload = chunk
    if mode == "messages":
        token, meta = payload
        if token.content:
            yield sse("delta", {"text": token.content, "agent": meta.get("langgraph_node")})
    elif mode == "custom":
        yield sse("activity", payload)
```

> SSE 事件名、字段名必须与 Go 版一致（`08 章 §4`），前端 72k 行不改。

---

## 4. 用量记账

### 4.1 采集

LangChain 的 `AIMessage.usage_metadata` 已统一：`{input_tokens, output_tokens, total_tokens, input_token_details{cache_read, cache_creation}}`。用 `BaseCallbackHandler` 统一落库：

```python
class UsageRecorder(BaseCallbackHandler):
    async def on_llm_end(self, response, **kwargs):
        for gen in response.generations:
            msg = gen.message
            usage = getattr(msg, "usage_metadata", None) or {}
            await repo.llm.record(
                task_id=self.task_id, intent_id=self.intent_id, agent=self.agent,
                profile_id=self.profile_id, model=msg.response_metadata.get("model_name"),
                usage=usage, latency_ms=self.elapsed(), ok=True,
            )
```

### 4.2 聚合视图

| 视图 | 来源 | 用途 |
| --- | --- | --- |
| 每任务 token | `llm_records` 聚合 | 任务详情“Token 消耗” |
| 每模型/每天 | `GET /api/tokens/daily` | 仪表盘 |
| 缓存命中率 | `usage.input_token_details.cache_read` | 优化 prompt 结构 |
| 每任务成本 | token × profile 单价（settings 配置） | 预算告警 |

> Go 版有 `db/llm_usage.go` 与 `tokens/*` 路由；Python 侧保持同样的响应结构，只在写入侧换成 callback。

---

## 5. 可观测性

| 层 | 工具 | 落地 |
| --- | --- | --- |
| 结构化日志 | `structlog`（JSON） | 字段：`task_id, intent_id, round, agent, tool, duration_ms, outcome` |
| 追踪 | OpenTelemetry（`opentelemetry-instrumentation-fastapi/asyncpg`） | 每意图一个 span，工具调用为子 span |
| LLM 追踪 | LangSmith（可选，环境变量开启） | 每 thread 一个 trace；**注意数据合规**：目标响应可能含敏感信息，生产默认关闭 |
| 指标 | Prometheus（`prometheus-fastapi-instrumentator`） | `QS_llm_calls_total{provider,model,ok}`、`QS_worker_running`、`QS_task_rounds`、`QS_tool_duration_seconds` |
| 审计 | `server_logs` + `tool_usage` + `mcp_audit_log` | 前端“后端日志”页 |

必须有的 5 个告警：

1. 单任务 token 增速 > 阈值（预算失控）；
2. `model_error` 比例 > 5%（provider 故障）；
3. worker 平均步数 > 30（prompt 或工具出问题）；
4. checkpoint 表体积周增长 > 20%（膨胀）；
5. 待审批积压 > 20 条（人不在或规则太严）。

---

## 6. Structured Output（judge / 报告 / 归并）

用于 `intercept judge`、`findings 归并判定`、`报告结构`：

```python
class JudgeVerdict(BaseModel):
    decision: Literal["allow", "deny", "ask"]
    reason: str
    confidence: float = Field(ge=0, le=1)

judge = model.with_structured_output(JudgeVerdict, method="json_schema")
```

| 注意 | 说明 |
| --- | --- |
| 不是所有 provider 支持 `json_schema` | 退化到 `function_calling`，再退化到“JSON 文本 + 解析 + 修复” |
| 解析失败要可观测 | 记录原始输出，计数 `structured_parse_failed` |
| 判定要保守 | `confidence < 0.6` → 强制 `ask`（走人工） |

---

## 7. 成本与限流

| 机制 | 实现 |
| --- | --- |
| 全局并发 | `asyncio.Semaphore(QS_LLM_CONCURRENCY)` 包住所有 `ainvoke` |
| 每 profile 并发 | 每个 profile 一个 semaphore（`max_concurrency`） |
| 每任务 token 预算 | `tasks.token_budget`；超预算 → 暂停任务 + 通知（不静默烧钱） |
| 每任务请求速率 | 令牌桶（`QS_TASK_RPS`，默认 2/s） |
| 重试预算 | 每意图最多 2 次整轮重试；每轮最多 4 次单请求重试 |
| 摘要/判定用便宜模型 | `role=summarizer/judge` 的 profile，避免用主力模型跑压缩 |
