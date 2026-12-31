"""环境等价库映射（docs/131 第 5 项）。

实测 02 题：`eth_hash` 没装，它 sed 改脚本三次：
`from eth_hash.auto import keccak` → `from Crypto.Hash import keccak`。
这类"缺库 → 有等价替代"的映射应该由环境事实直接给出，而不是让模型每次现补。

只登记**确定等价**的替换（不猜语义），并且只在原库不可用时提示。
"""

from __future__ import annotations

import contextlib
import importlib

#: 缺失库 → 候选替代（按顺序试，第一个能 import 的胜出）
EQUIVALENTS: dict[str, tuple[str, ...]] = {
    "eth_hash": ("Crypto.Hash.keccak", "sha3"),
    "eth_abi": ("eth_abi",),
    "web3": ("eth_account", "Crypto"),
    "sha3": ("Crypto.Hash.keccak", "hashlib"),
    "eth_account": ("Crypto", "ecdsa"),
    "nacl": ("Crypto", "cryptography"),
    "jwt": ("jose", "Crypto"),
    "requests": ("httpx", "urllib.request"),
    "bs4": ("lxml", "html.parser"),
    "yaml": ("json",),
    "z3": ("z3solver", "pyeda"),
}


def _importable(mod: str) -> bool:
    with contextlib.suppress(Exception):
        importlib.import_module(mod.split(".")[0])
        return True
    return False


def missing_map(limit: int = 6) -> list[str]:
    """列出"缺了但有等价替代"的库（每条一行事实）。"""
    out: list[str] = []
    for lib, alts in EQUIVALENTS.items():
        if _importable(lib):
            continue
        usable = [a for a in alts if a != lib and _importable(a)]
        if not usable:
            continue
        out.append(f"- `{lib}` 没装 → 用 `{usable[0]}` 代替"
                   + (f"（备选 {'、'.join(usable[1:])}）" if len(usable) > 1 else "")
                   + "；不要 `pip install`（出网被拒），也不要 sed 改第三方库源码。")
        if len(out) >= limit:
            break
    return out


def facts() -> str:
    rows = missing_map()
    if not rows:
        return ""
    return ("\n## 缺库 → 等价替代（本机实测 import 通过）\n" + "\n".join(rows))
