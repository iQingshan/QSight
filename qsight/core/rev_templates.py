"""逆向/二进制分析的**可运行模板**（docs/173 P2-1）。

背景：`tools/bin` 只有 jadx+jre，`r2/ghidra/frida/pwntools` 全缺；实测二进制类题
（f2-01/04/08、f1-01）网络动作只占 6–22%，其余全在 `bash` 里手搓，失败率 46%。
没有工具链的时候，**别让模型从零写解析器** —— 直接给一段能跑的脚本，改两个常量即可。

只给"读字节 + 算数"这类通用模板，与题型无关：
`elf` / `pe` / `struct` / `xor` / `crc` / `rc4` / `strings` / `pattern` / `stack`。
"""

from __future__ import annotations

from typing import Any

_T = {}

_T["elf"] = r'''import struct, sys
p = sys.argv[1] if len(sys.argv) > 1 else "SAMPLE"
d = open(p, "rb").read()
assert d[:4] == b"\x7fELF", "not ELF"
cls, endian = d[4], "little" if d[5] == 1 else "big"
is64 = cls == 2
e = "<" if endian == "little" else ">"
print("bits", 64 if is64 else 32, "endian", endian, "size", len(d))
if is64:
    e_type, e_machine, _, e_entry, e_phoff, e_shoff = struct.unpack_from(e + "HHIQQQ", d, 16)
    print("type", e_type, "machine", e_machine, "entry", hex(e_entry))
    phnum, shnum = struct.unpack_from(e + "HH", d, 56)
else:
    e_type, e_machine, _, e_entry, e_phoff, e_shoff = struct.unpack_from(e + "HHIII I", d, 16)
    print("type", e_type, "machine", e_machine, "entry", hex(e_entry))
    phnum, shnum = struct.unpack_from(e + "HH", d, 44)
def z(off):
    end = d.find(b"\x00", off)
    return d[off:end].decode("utf-8", "replace")
for i in range(shnum):
    base = e_shoff + i * (64 if is64 else 40)
    if base + 40 > len(d):
        break
    name, typ = struct.unpack_from(e + "II", d, base)
    if is64:
        _, _, off, size = struct.unpack_from(e + "QQQQ", d, base + 16)
    else:
        _, _, off, size = struct.unpack_from(e + "IIII", d, base + 16)
    print(f"  sh[{i}] {z(e_shoff + shnum * (64 if is64 else 40) + name)[:24] or '?':24s}"
          f" type={typ} off={off} size={size}")
'''

_T["pe"] = r'''import struct, sys
p = sys.argv[1] if len(sys.argv) > 1 else "SAMPLE.dll"
d = open(p, "rb").read()
pe = struct.unpack_from("<I", d, 0x3C)[0]
assert d[pe:pe + 4] == b"PE\x00\x00", "not PE"
machine, nsec, _, _, _, optsz, chars = struct.unpack_from("<HHIIIHH", d, pe + 4)
opt = pe + 24
magic = struct.unpack_from("<H", d, opt)[0]
is64 = magic == 0x20B
print("machine", hex(machine), "sections", nsec, "bits", 64 if is64 else 32)
base = struct.unpack_from("<I", d, opt + 28)[0]
entry = struct.unpack_from("<I", d, opt + 16)[0]
print("image_base", hex(base), "entry_rva", hex(entry))
sec = opt + optsz
for i in range(nsec):
    o = sec + i * 40
    name = d[o:o + 8].rstrip(b"\x00").decode("latin1")
    vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", d, o + 8)
    print(f"  {name:8s} rva={hex(vaddr)} vsize={vsize} raw={hex(rptr)} size={rsize}")
'''

_T["struct"] = r'''import struct
d = open("SAMPLE", "rb").read()
# ① 先猜结构体：把前 256 字节按 4 字节一组打出来，找"像指针/长度/魔数"的字段
for off in range(0, min(len(d), 256), 16):
    row = d[off:off + 16]
    u32 = struct.unpack("<" + "I" * (len(row) // 4), row[:len(row) // 4 * 4]) if len(row) >= 4 else ()
    print(f"{off:04x} {row.hex(' '):<48s} {[hex(x) for x in u32]}")
# ② 已知布局后照抄：struct.unpack_from("<IHHII", d, OFFSET)
'''

_T["xor"] = r'''d = open("SAMPLE", "rb").read()
target = b"flag{"          # 已知明文开头，或改成任何你看到的特征串
for klen in range(1, 33):                      # 单字节 ~ 32 字节滚动密钥
    for start in range(0, 8):
        key = bytes(d[start + i] ^ target[i] for i in range(min(len(target), len(d) - start)))
        if not key or key == b"\x00" * len(key):
            continue
        dec = bytes(c ^ key[i % len(key)] for i, c in enumerate(d))
        if b"flag{" in dec or b"http" in dec[:4000] or dec[:2] in (b"MZ", b"\x7fE"):
            print("keylen", len(key), "key", key.hex(), "start", start)
            print(dec[:200])
            open("SAMPLE.xor.dec", "wb").write(dec)
            raise SystemExit
print("no single-byte/repeating key found — 试 crc/rc4/自定义")
'''

_T["crc"] = r'''import binascii
d = open("SAMPLE", "rb").read()
# 常见校验：把"数据里嵌着的 4 字节"当校验值，反推它校验的是哪段
for off in range(0, min(len(d), 512) - 4):
    v = int.from_bytes(d[off:off + 4], "little")
    for start in (0, 4, 8, 16, 32):
        for end in (off, len(d)):
            if start >= end:
                continue
            c = binascii.crc32(d[start:end]) & 0xFFFFFFFF
            if c == v:
                print("crc32 hit:", f"field@{off}", f"data[{start}:{end}]", hex(v))
    if off > 128:
        break
print("若未命中：试 crc16(modbus/ccitt)、adler32、或自定义多项式")
'''

_T["rc4"] = r'''def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

d = open("SAMPLE", "rb").read()
for key in (b"secret", b"key", b"admin", b"flag", b"1234", b"password"):
    r = rc4(key, d)
    if b"flag{" in r or b"MZ" == r[:2] or b"\x7fELF" == r[:4]:
        print("key", key, r[:120]); open("SAMPLE.rc4.dec", "wb").write(r); break
else:
    print("常见 key 未命中：从二进制里 strings 出的常量当 key 再试")
'''

_T["strings"] = r'''import re
d = open("SAMPLE", "rb").read()
pat = re.compile(rb"[\x20-\x7e]{6,}")
for m in pat.finditer(d):
    s = m.group(0).decode("latin1")
    if re.search(r"(flag|pass|key|secret|token|http|/api|admin|user|\.php|\.json|SELECT)", s, re.I):
        print(f"{m.start():08x} {s[:120]}")
print("--- 宽字符（UTF-16LE）---")
for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", d):
    print(f"{m.start():08x} {m.group(0).decode('utf-16le', 'replace')[:120]}")
'''

_T["pattern"] = r'''# 找偏移（等价于 pattern_offset）：给一段已知模式的输入，算它落在栈上的位置
import struct
INPUT = "AAAABBBBCCCCDDDDEEEEFFFF"     # 你喂进去的模式串
CRASH = 0x46464646                    # 崩溃时的返回地址 / 越界值（十六进制）
idx = INPUT.find(struct.pack("<I", CRASH).decode("latin1", "replace"))
print("offset(低4字节)", idx if idx >= 0 else "未命中：检查字节序/大小端")
for enc, name in (("<I", "little"), (">I", "big")):
    for start in range(0, 8):
        seg = INPUT[start:start + 4]
        if len(seg) < 4:
            continue
        if struct.unpack(enc, seg.encode("latin1", "replace"))[0] == CRASH:
            print(name, "offset =", start)
'''

_T["stack"] = r'''# 栈布局速查（写 payload 用）：局部缓冲 + saved rbp + 返回地址
# 用法：改成你反汇编里看到的尺寸
BUF = 0x40          # 局部缓冲大小（sub rsp, N 里的 N）
SAVED_RBP = 8       # 64 位 8 / 32 位 4
RET = 8
payload = b"A" * BUF + b"B" * SAVED_RBP + b"C" * RET
print("payload 长度", len(payload), "→ 覆盖返回地址的偏移", BUF + SAVED_RBP)
# 64 位注意：返回地址不能含 00；canary 存在时先泄露再写
'''

_KINDS = tuple(_T)


def template(kind: str = "elf", detail: str = "") -> str:
    """返回一段可直接跑的模板脚本 + 使用说明（不依赖任何第三方库）。"""
    k = str(kind or "elf").strip().lower()
    if k not in _T:
        return ("ERROR: 未知模板 `" + k + "`。可用：" + " / ".join(_KINDS)
                + "。选一个最接近的，把常量改成你看到的实数即可。")
    body = _T[k]
    tail = ""
    if detail:
        tail = f"\n# 提示：本题上下文 —— {str(detail)[:200]}\n"
    return (f"# 模板 `{k}`（纯标准库，改常量后直接 `python this.py SAMPLE`）\n"
            f"# 保存后执行：`write_file('rev_{k}.py', <下面全文>)` → `bash('python rev_{k}.py SAMPLE')`\n"
            "```python\n" + body + "```\n" + tail
            + "# 如果模板跑不出结果，说明算法不是常见那几种：把 strings 的候选常量逐个当 key 试，"
              "或改用 `bin_inspect` 看符号/导入表定位真正的解密函数。")


def kinds() -> list[str]:
    return list(_KINDS)
