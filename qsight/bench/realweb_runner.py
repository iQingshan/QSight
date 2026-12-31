"""Real Web/API evaluation runner (Phase 3; no CTF/flag scoring).

Usage (do not run as part of code landing):
  python -m qsight.bench.realweb_runner --target https://target.example \
      --goal "对授权目标做完整漏洞评估" --timeout 1800

Creates a normal QSight assessment task through the local API, waits for a
terminal state, then collects /api/tasks/{id}/telemetry and writes a report.
Targets must be authorized test instances (Juice Shop/WebGoat/DVWA/Vulhub).
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.request
from pathlib import Path
from typing import Any

from qsight.core.realweb_eval import score_row


def _request(base: str, method: str, path: str, payload: dict | None = None,
             *, timeout: float = 30.0) -> dict:
    data = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def build_task_payload(target: str, *, goal: str = "", max_workers: int = 4) -> dict:
    return {
        "title": f"RealWeb · {target[:80]}",
        "goal": goal or (
            "对授权目标做完整、可复现的 Web/API 漏洞评估：先确认入口/认证/身份，"
            "再做基线、参数、身份矩阵、业务逻辑与验证；每个 finding 必须有最小请求/响应、"
            "根因、影响与证据索引；不要求 flag。"),
        "scope": [target],
        "category": "realweb_eval",
        "mode": "assessment",
        "success_criteria": "高/中危 finding 有证据与报告；输出结论、缺口与修复建议；不要求 flag。",
        "max_workers": int(max_workers),
    }


def run_one(base: str, target: str, *, goal: str = "", timeout_s: int = 1800,
            poll_s: int = 10, max_workers: int = 4) -> dict:
    created = _request(base, "POST", "/api/tasks", build_task_payload(target, goal=goal,
                                                                      max_workers=max_workers))
    tid = str(created.get("id") or "")
    if not tid:
        return {"ok": False, "target": target, "error": created}
    deadline = time.monotonic() + int(timeout_s)
    terminal = {"done", "stopped", "failed", "interrupted", "completed", "cancelled"}
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = _request(base, "GET", f"/api/tasks/{tid}")
        if str(last.get("status") or "") in terminal:
            break
        time.sleep(max(1, int(poll_s)))
    try:
        tel = _request(base, "GET", f"/api/tasks/{tid}/telemetry")
    except Exception as exc:                                       # noqa: BLE001
        tel = {"error": str(exc)}
    nv = int(tel.get("tokens_per_verified") or 0)
    verified = 0
    if nv:
        verified = int(tel.get("tokens", 0) // max(1, nv))
    row = score_row(verified=verified, false_positives=0, tokens=int(tel.get("tokens") or 0),
                    first_evidence_s=tel.get("first_finding_s"),
                    first_verified_s=tel.get("first_verified_s"),
                    impact=0, scope_violations=0,
                    human_takeover_s=None)
    row.update({"ok": str(last.get("status") or "") in terminal,
                "task_id": tid, "target": target,
                "status": last.get("status"), "terminal_reason": last.get("terminal_reason"),
                "telemetry": tel})
    return row


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8787")
    ap.add_argument("--target", action="append", required=True,
                    help="authorized target URL; repeat for multiple targets")
    ap.add_argument("--goal", default="")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--poll", type=int, default=10)
    ap.add_argument("--max-workers", type=int, default=4)
    ap.add_argument("--report", default="")
    a = ap.parse_args()
    rows = []
    for target in a.target:
        rows.append(run_one(a.base, target, goal=a.goal, timeout_s=a.timeout,
                            poll_s=a.poll, max_workers=a.max_workers))
    out = {"metric": "realweb_eval", "rows": rows}
    text = json.dumps(out, ensure_ascii=False, indent=2)
    if a.report:
        Path(a.report).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
