"""通用高价值领域打法（domain playbooks）。

把"题面/意图里出现某类信号 → 先按哪套方法论走"做成**确定性选择**，并指向
``skills/<name>/SKILL.md`` 下的可加载技能卡（worker 用 ``load_skill`` 取正文）。

设计约束：
* 只按文本特征词命中，不依赖目标/题型/flag，不写死任何目标名或地址；
* 没命中就返回空串，不往 planner 上下文里塞噪声；
* 每张卡是**可执行 checklist**（先证明什么 → 再扩大），不是 payload 大全；
* 与 ``tactic_cards`` / ``pentest_domains`` 互补：这里只补"具体领域怎么下手"。

对外入口：
    ``select(text, limit=2)`` → ``Playbook`` 列表（按得分/优先级）
    ``names_for(text, limit=2)`` → 技能名列表
    ``render(text, limit=2, max_chars=900)`` → 最小 planner Markdown 块
    ``planner_context(store, task_id, brief=None)`` → 异步版（brief 缺省从任务行取）
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

SCHEMA = "qsight.domain_playbooks.v1"
#: 低于该得分不命中（单词级触发如 "登录" 只有 1 分，避免把普通弱口令题也当状态机）
MIN_SCORE = 2
DEFAULT_LIMIT = 2
DEFAULT_MAX_CHARS = 900


@dataclass(frozen=True)
class Playbook:
    """一个领域打法：id 用于选择，skill 对应 skills/ 下的技能包目录名。"""

    id: str
    skill: str
    title: str
    summary: str
    triggers: tuple[tuple[re.Pattern[str], int], ...]
    order: int = 0

    def score(self, text: Any) -> int:
        low = str(text or "").lower()
        total = 0
        for pat, weight in self.triggers:
            n = len(pat.findall(low))
            if n:
                total += int(weight) * min(n, 3)
        return total


def _t(pattern: str, weight: int) -> tuple[re.Pattern[str], int]:
    return (re.compile(pattern, re.I), int(weight))


#: 顺序 = 同分时的优先级；每个 id/skill 唯一。
PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook(
        id="ssti_theme",
        skill="ssti-theme",
        title="模板/主题渲染 SSTI",
        summary="先定位「保存字段→激活/挂载→真实渲染」状态链，再用算术探针确认求值，最后最小化读/执行取证；"
                "保存回显不等于渲染。",
        triggers=(
            _t(r"ssti|模板注入|模板渲染|服务端模板|模板引擎|template\s*injection|server[- ]side\s*template", 5),
            _t(r"主题|theme|模板预览|自定义模板|模板上下文|渲染上下文|预览|preview|布局模板|render\.php", 2),
            _t(r"模板|template|渲染|render", 1),
        ),
        order=0,
    ),
    Playbook(
        id="blind_command",
        skill="blind-command-extraction",
        title="盲命令注入与无回显提取",
        summary="先固定实例/会话做正负对照建稳定 oracle，再本地演练 payload、用 grep -F/编码按字符集提取，"
                "漂移先重验 oracle。",
        triggers=(
            _t(r"命令注入|命令执行|远程命令|\brce\b|command\s*injection|os\s*command|exec\s*\(|shell\s*注入", 5),
            _t(r"盲命令|盲打|不回显|无回显|没有回显|不回传|不返回输出|no\s*output", 3),
            _t(r"ping|nslookup|traceroute|诊断|diag|oracle|提取|exfil", 1),
        ),
        order=1,
    ),
    Playbook(
        id="graph_idor",
        skill="graph-idor",
        title="网关/路由/关系图 IDOR",
        summary="先读 OpenAPI/schema 认真正入口，再按关系边 BFS 并换身份比对对象内容；200/占位 flag 不算成功，"
                "别把关联查询先当 SSRF。",
        triggers=(
            _t(r"关联查询|关系图|图遍历|knowledge\s*graph|note\s*graph|graph\s*travers|related|relation|"
               r"节点关系|图谱|边关系|edges?\b", 4),
            _t(r"idor|对象引用|越权|insecure\s*direct|水平越权|垂直越权|object\s*reference|object\s*level", 2),
            _t(r"网关|gateway|路由|route|service\s*registry|upstream|前缀映射|prefix\s*map", 2),
            _t(r"\bref\b|node[_ ]?id|相邻\s*id|遍历|对象\s*id", 1),
        ),
        order=2,
    ),
    Playbook(
        id="auth_state_machine",
        skill="state-machine-auth",
        title="认证/业务状态机",
        summary="先画状态迁移与身份入口，再找跳过/重放/改字段/乱序，独立 GET 回读副作用；会话与 JWT 一并查。",
        triggers=(
            _t(r"状态机|state\s*machine|状态流转|状态迁移|多步流程|流程绕过|业务状态|状态跳转", 5),
            _t(r"邀请|invite|注册|register|验证码|otp|captcha|审批|审核|activate|激活|重置密码|忘记密码|改密|"
               r"reset\s*password|邮箱验证|换绑", 3),
            _t(r"会话固定|session\s*fixation|jwt|token\s*生命周期|token\s*复用|接管|账号接管|权限提升|提权", 2),
            _t(r"认证|auth|登录|login|role|角色|admin|管理员", 1),
        ),
        order=3,
    ),
    Playbook(
        id="race_pow",
        skill="race-pow",
        title="并发竞态 / PoW / 限流",
        summary="先找业务守恒不变量与 check-then-act 窗口，再并发打点并回读净效果；PoW 先正向求解、再找校验/复用弱点。",
        triggers=(
            _t(r"竞态|race|条件竞争|并发|concurr|同时提交|重复提交|幂等|idempoten|double[- ]?spend|双花|"
               r"超卖|超发|一券多领|重复领取", 5),
            _t(r"proof\s*of\s*work|(?<![a-z])pow(?![a-z])|工作量证明|防刷|限流|rate[- ]?limit|anti[- ]?bot|"
               r"挑战|challenge|nonce|difficulty|难度|风控|频率限制", 3),
            _t(r"限购|库存|余额|优惠券|券|退款|提现|积分|抢购|秒杀|领取|下单|支付", 1),
        ),
        order=4,
    ),
    Playbook(
        id="android_runtime",
        skill="android-runtime-protocol",
        title="Android 运行时协议与反逆向",
        summary="先拆 Manifest/DEX/so 还原真实请求、签名与加密，再测 deep link/设备信任；包内明文先验证，"
                "最终用服务端回放闭环。",
        triggers=(
            _t(r"android|apk|dex|smali|jadx|frida|jni|androidmanifest|deep\s*link|deeplink|intent[- ]?filter|"
               r"\badb\b|\.so\b|native\s*层", 5),
            _t(r"可信设备|trusted\s*device|设备检测|设备绑定|root\s*检测|模拟器|emulator|pinning|证书固定|"
               r"加固|脱壳|反调试", 3),
            _t(r"反逆向|反编译|运行时协议|客户端协议|加密数据|抓包|hook|健康\s*app", 2),
        ),
        order=5,
    ),
    Playbook(
        id="multi_tenant_sql",
        skill="multi-tenant-sql",
        title="多租户 SQL / Presto 隔离",
        summary="先定位租户 id 来源与查询面，再跨身份/跨租户比对行、检查过滤谓词与元数据泄露；UI 过滤不等于隔离。",
        triggers=(
            _t(r"多租户|multi[- ]?tenant|租户隔离|tenant|presto|trino|hive|catalog|行级安全|\brls\b|"
               r"跨租户|数据集隔离|数据隔离|schema\s*隔离", 4),
            _t(r"sql\s*注入|sqli|sql|查询引擎|查询接口|联合查询|union\s*select|information_schema|"
               r"where\s*条件|过滤条件|数据集|dataset", 1),
            _t(r"presto|trino|hive|查询|query", 1),
        ),
        order=6,
    ),
)

_BY_ID: dict[str, Playbook] = {p.id: p for p in PLAYBOOKS}
_BY_SKILL: dict[str, Playbook] = {p.skill: p for p in PLAYBOOKS}


def playbook_ids() -> list[str]:
    return [p.id for p in PLAYBOOKS]


def get_playbook(key: str) -> Playbook | None:
    """按 id 或 skill 名取 playbook。"""
    k = str(key or "")
    return _BY_ID.get(k) or _BY_SKILL.get(k)


def catalog() -> list[dict[str, Any]]:
    return [{"id": p.id, "skill": p.skill, "title": p.title, "summary": p.summary,
             "card": f"skills/{p.skill}/SKILL.md"} for p in PLAYBOOKS]


def select(text: Any, *, limit: int = DEFAULT_LIMIT) -> list[Playbook]:
    """按触发词得分选出最多 ``limit`` 个领域打法；没命中返回 []。"""
    if not str(text or "").strip():
        return []
    scored: list[tuple[int, int, Playbook]] = []
    for pb in PLAYBOOKS:
        score = pb.score(text)
        if score >= MIN_SCORE:
            scored.append((score, pb.order, pb))
    scored.sort(key=lambda item: (-item[0], item[1]))
    try:
        cap = max(1, int(limit or 1))
    except (TypeError, ValueError):
        cap = DEFAULT_LIMIT
    return [pb for _, _, pb in scored[:cap]]


def names_for(text: Any, *, limit: int = DEFAULT_LIMIT) -> list[str]:
    """命中领域对应的技能名（可直接交给 ``skills.read_skill`` / worker ``load_skill``）。"""
    return [pb.skill for pb in select(text, limit=limit)]


def render(text: Any, *, limit: int = DEFAULT_LIMIT, max_chars: int = DEFAULT_MAX_CHARS) -> str:
    """最小 planner 上下文块：只给领域名、技能名与第一步，不塞整张 checklist。"""
    picked = select(text, limit=limit)
    if not picked:
        return ""
    lines = ["## 命中领域打法（通用方法，不适用就忽略）"]
    for pb in picked:
        call = f'load_skill("{pb.skill}")'
        lines.append(f"- **{pb.title}** → 技能 `{pb.skill}`：{pb.summary}（worker 先 `{call}`）")
    lines.append("- 把技能名写进下一条 intent 让 worker 先加载；命中只是线索，成立与否仍以响应差分取证。")
    out = "\n".join(lines)
    try:
        cap = max(120, int(max_chars or DEFAULT_MAX_CHARS))
    except (TypeError, ValueError):
        cap = DEFAULT_MAX_CHARS
    if len(out) > cap:
        out = out[: max(0, cap - 1)].rstrip() + "…"
    return out


async def brief_text(store: Any = None, task_id: Any = "") -> str:
    """从任务行拼 brief（title/goal/success_criteria/scope）；失败返回 ""。"""
    if store is None or not task_id:
        return ""
    try:
        task = await store.get_task(task_id) or {}
    except Exception:
        return ""
    parts = [str(task.get(k) or "") for k in ("title", "goal", "success_criteria", "category")]
    scope = task.get("scope")
    if isinstance(scope, str):
        try:
            scope = json.loads(scope)
        except Exception:
            scope = [scope]
    if isinstance(scope, (list, tuple)):
        parts.append(" ".join(str(x) for x in scope))
    elif scope:
        parts.append(str(scope))
    return "\n".join(x for x in parts if str(x).strip())


async def planner_context(store: Any = None, task_id: Any = "", brief: Any = None, *,
                          limit: int = DEFAULT_LIMIT, max_chars: int = DEFAULT_MAX_CHARS) -> str:
    """异步入口：``brief`` 缺省时从任务行取；任何异常保守返回 ""（不阻断 planner）。"""
    try:
        text = str(brief or "").strip()
        if not text:
            text = await brief_text(store, task_id)
        return render(text, limit=limit, max_chars=max_chars)
    except Exception:
        return ""


__all__ = [
    "SCHEMA", "MIN_SCORE", "DEFAULT_LIMIT", "DEFAULT_MAX_CHARS",
    "Playbook", "PLAYBOOKS", "playbook_ids", "get_playbook", "catalog",
    "select", "names_for", "render", "brief_text", "planner_context",
]
