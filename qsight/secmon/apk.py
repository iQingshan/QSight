"""APK 静态分析（纯标准库）：不依赖 jadx/apktool 也能先把答案捞出来。

为什么需要：9 道题是"下载并逆向这个 App 附件找 flag"，而本机没有 jadx/apktool/
unzip。但这类题的 flag 绝大多数就躺在三类地方，用 zipfile + 正则就能拿到：
  1. `assets/` / `res/raw/` 里的明文或 base64 文件；
  2. `classes*.dex` 的字符串常量池（flag 常以常量形式硬编码）；
  3. `AndroidManifest.xml` / `strings.xml` 里的可疑键值。

它不替代反编译（看不到控制流），但能把"值不值得上 jadx"这个判断提前到 1 秒内。
纯函数 + 一个 `apk_inspect(path)` 入口，注册为工具后由模型自己决定是否用。
"""
from __future__ import annotations

import base64
import binascii
import re
import zipfile
from pathlib import Path
from typing import Any

#: 常见答案形态：flag{...}、ctf 前缀、UUID 形、长 base64 串
_FLAG_RX = re.compile(rb"(?i)(?:flag|ctf|key|token|secret)\{[^}\r\n]{4,200}\}")
_UUID_RX = re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_B64_RX = re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")
_STR_RX = re.compile(rb"[\x20-\x7e]{6,}")

#: 值得先看的条目（按命中概率排序）
_PRIORITY = ("assets/", "res/raw/", "AndroidManifest.xml", "res/values/strings.xml")


def _dex_strings(blob: bytes) -> list[str]:
    """dex 的字符串常量池是 uleb128 长度的 UTF-8 串序列。

    不做完整 dex 解析（那要处理 leb128 偏移表），直接扫可打印 ASCII 段
    已足够覆盖"硬编码 flag/URL/密钥"这类目标。
    """
    out: list[str] = []
    for m in _STR_RX.finditer(blob):
        s = m.group(0).decode("latin-1", "ignore")
        if len(s) >= 6:
            out.append(s)
    return out


def _try_decode(s: str) -> str:
    """把像 base64 的串还原一次；解不出就原样返回。"""
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
        txt = raw.decode("utf-8", "ignore")
        return txt if sum(c.isprintable() for c in txt) >= len(txt) * 0.8 and txt else s
    except (binascii.Error, ValueError):
        return s


def inspect(path: str, *, max_entries: int = 400, max_hits: int = 40) -> dict[str, Any]:
    """返回 {ok, entries, hits:[{where, kind, value}], strings_sample}。"""
    p = Path(path)
    if not p.exists():
        return {"ok": False, "error": f"文件不存在：{path}"}
    if p.suffix.lower() not in {".apk", ".zip", ".aab", ".xapk"}:
        return {"ok": False, "error": f"不是 APK/ZIP：{p.suffix}"}
    try:
        zf = zipfile.ZipFile(p)
    except Exception as exc:                                  # noqa: BLE001
        return {"ok": False, "error": f"打不开压缩包：{type(exc).__name__}: {exc}"}

    try:
        names = zf.namelist()
        # 先看优先级高的条目，再看其余（大文件跳过）
        ordered = ([n for n in names if n.startswith(_PRIORITY)]
                   + [n for n in names if not n.startswith(_PRIORITY)])
        hits: list[dict[str, str]] = []
        dex_strings: list[str] = []
        scanned = 0
        for n in ordered[:max_entries]:
            if len(hits) >= max_hits:
                break
            try:
                info = zf.getinfo(n)
            except KeyError:
                continue
            if info.file_size > 24 * 1024 * 1024:
                continue
            try:
                blob = zf.read(n)
            except Exception:                                 # noqa: BLE001
                continue
            scanned += 1
            for kind, rx in (("flag", _FLAG_RX), ("uuid", _UUID_RX)):
                for m in rx.finditer(blob):
                    hits.append({"where": n, "kind": kind,
                                 "value": m.group(0).decode("utf-8", "ignore")[:200]})
                    if len(hits) >= max_hits:
                        break
            if n.endswith(".dex"):
                ss = _dex_strings(blob)
                dex_strings.extend(ss[:4000])
                for s in ss:
                    if re.search(r"(?i)flag\{|ctf", s):
                        hits.append({"where": n, "kind": "dex-flag", "value": s[:200]})
            # 明文/可解码内容里的长串
            if not n.endswith((".dex", ".arsc")) and info.file_size < 4 * 1024 * 1024:
                with_txt = blob.decode("utf-8", "ignore")
                if with_txt and sum(c.isprintable() for c in with_txt) > len(with_txt) * 0.7:
                    for m in _B64_RX.finditer(blob):
                        dec = _try_decode(m.group(0).decode("latin-1"))
                        if re.search(r"(?i)flag\{|ctf\{", dec):
                            hits.append({"where": n, "kind": "b64-flag", "value": dec[:200]})
    finally:
        zf.close()

    # 去重（同值只留第一次出现）
    seen: set[str] = set()
    uniq = []
    for h in hits:
        k = h["value"].lower()
        if k in seen:
            continue
        seen.add(k)
        uniq.append(h)

    # dex 里像"线索"的串（URL / 路径 / 密钥名），供模型判断往哪挖
    leads = [s for s in dict.fromkeys(dex_strings)
             if re.search(r"(?i)^(https?://|/api/|/admin|secret|token|passw|key)", s)][:30]
    return {"ok": True, "entries": len(names), "scanned": scanned,
            "hits": uniq, "dex_leads": leads[:30]}


def render(res: dict[str, Any]) -> str:
    """给模型看的可读结果。"""
    if not res.get("ok"):
        return f"ERROR: {res.get('error')}"
    lines = [f"APK 共 {res['entries']} 个条目，扫描 {res['scanned']} 个"]
    hits = res.get("hits") or []
    if hits:
        lines.append(f"\n命中 {len(hits)} 条可疑值：")
        for h in hits[:20]:
            lines.append(f"  [{h['kind']}] {h['where']} → {h['value'][:120]}")
    else:
        lines.append("没有直接命中 flag 形态的值。")
    leads = res.get("dex_leads") or []
    if leads:
        lines.append("\ndex 里像线索的串（URL/路径/密钥名）：")
        for s in leads[:15]:
            lines.append(f"  - {s[:120]}")
    lines.append("\n说明：这是静态扫串，看不到控制流。要理解校验逻辑（比如"
                 "『让 isSolved() 返回 true』）仍需要反编译；本结果可用来判断值不值得。")
    return "\n".join(lines)
