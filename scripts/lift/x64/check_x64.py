"""Checks generated/lifted/x64/game_x64.bin (translate.py) against the game's image, without starting the game.

    python scripts/lift/x64/check_x64.py [code|entries|step|calls|nest|stop|bench|cases|native|nativebench|mutants] [--jobs N] [--limit N] [--rounds N] [--seed N]
                                         [--cores efficiency|performance] [--address A]

code      every translated instruction: its x64 code is disassembled again (capstone, 64-bit) and must be the text this
          file derives from the original instruction's own disassembly (capstone, 32-bit). Nothing of encode.py is used:
          the rules for registers, addresses, stack instructions, calls and returns are written here a second time, from
          the text. A jump or call must land on the code of the address the original goes to.
entries   what reads_flags of translate.py takes for granted. The functions that read a status flag they are entered with
          are FLAG_ENTRIES and code nothing calls or points to (the tails of longer functions). The calls whose returned
          flags are read are of FLAG_RESULTS, which call nothing and write every flag, and of NO_RETURN.
step      port/lifted_live/test_x64.c: each translated instruction run alone from random states beside the lifted code.
stop      the same program: a request to stop the guest's threads is seen at every function's entry.
mutants   translations with one deliberate mistake each (MUTANTS): code, and step or calls, must find every one.
calls     the same program: each function run from random states through both, with everything it calls.
nest      calls, with imports that call the game back, leave such a call for a frame above it and end the thread.
bench     calls, and the time per instruction both ways of the runs of 500 instructions or more.
native    the same program: the native functions of live.exe --x64-native (x64_rt.h) against the same translated code
          without them, from made-up states and from the calls --cases recorded at their resume points, when it is there.
nativebench  the same program: those calls (without them a made-up frame), timed both ways on the first processor.
cases     the same program: calls the game made, recorded by live.exe --native-capture, run again both ways, compared and
          timed, and timed with the native stand-ins on. --rounds N: the first N of each entry point (0: all).
          Both run below normal priority on the efficiency cores of a hybrid processor, out of the way of what the user
          runs. The flags an instruction leaves undefined differ between the core types, so they are compared only with
          --cores performance, whose behaviour the lifted code has.

  profile the sampling profiler on test_x64_live.exe: it names translated functions and the callers of imports.
  left    how many instructions step, calls, nest and cases have compared since the last build, all their runs
          together, and with --live-cov how many of those a live run executed; lists the kinds of the others.
  all     code, entries, stop, step, calls, nest and live side by side, about a minute: gate.py's x64 step.
  live    live.exe's own dispatch loop, imports, fault handlers, exceptions, threads and stops (port/lifted_live/
          test_x64_live.c includes live_main.c): the C runtime started and used by both, no code of the game's start-up.

Exit code 1 when anything differs.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

import translate  # noqa: E402
from image import GENERATED, IMAGE_BASE, load_image  # noqa: E402

WIDE = {"eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx", "ebp": "rbp", "esi": "rsi", "edi": "rdi", "esp": "r15"}
REG = re.compile(r"\b(e?[abcd]x|e?[sb]p|e?[sd]i)\b")
MEM = re.compile(r"\[([^\]]*)\]")
SEG = re.compile(r"\b(ds|ss|es|cs):")
HIGH = {"ah": "eax", "ch": "ecx", "dh": "edx", "bh": "ebx"}
LOW = {"eax": "al", "ecx": "cl", "edx": "dl", "ebx": "bl"}
DROP_PREFIX = re.compile(r"^(bnd|notrack|repz|repne|rep) (?=ret|jmp|call|j)")
POLL = "mov r8d, dword ptr [r12 - 8]"
S: dict = {}


def load(path: Path) -> dict:
    data = path.read_bytes()
    magic, version, code_at, code_size, n, guest_at, host_at = translate.HEADER.unpack_from(data)[:7]
    if magic != translate.MAGIC or version != translate.VERSION:
        raise SystemExit(f"{path}: not a translation of this version")
    return {"code": data[code_at:code_at + code_size], "guest": np.frombuffer(data, np.uint32, n, guest_at),
            "host": np.frombuffer(data, np.uint32, n, host_at)}


def _init(path: Path, entries: frozenset, probes: dict) -> None:
    import capstone  # noqa: PLC0415
    S.update(load(path), entries=entries, probes=probes, image=load_image(),
             md32=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32), md64=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64))
    S["guest_of"] = dict(zip(S["host"].tolist(), S["guest"].tolist()))
    translate._init(entries, probes)


def number(text: str) -> int:
    return int(text, 16) if "0x" in text else int(text)


def address(text: str, lea: bool, wrap: bool) -> tuple[str, str]:
    """The host text of a guest memory operand's inside, and the registers' width in it (64 or 32)."""
    parts = re.sub(r"\s*-\s*", " + -", text).split(" + ") if not text.startswith("-") else [text]
    base = index = None
    disp = 0
    for p in parts:
        p = p.strip()
        if "*" in p:
            index = p
        elif p in WIDE:
            if base is None:
                base = p
            else:
                index = p
        elif p:
            disp += number(p.replace("- ", "-"))
    small = -0x10000 < disp < 0x10000
    narrow = not lea and (wrap or index is not None or (base is not None and not small) or (base is None and disp & 0x80000000 != 0))
    name = (lambda r: "r15d" if r == "esp" else r) if narrow else (lambda r: WIDE[r])
    out = []
    if base is not None:
        out.append(name(base))
    if index is not None:
        r, _, scale = index.partition("*")
        out.append(name(r) + (f"*{scale}" if scale else ""))
    text = " + ".join(out)
    if not out:
        return f"{hexa(disp & 0xFFFFFFFF)}", "32" if narrow else "64"
    if disp:
        text += f" {'-' if disp < 0 else '+'} {hexa(abs(disp))}"
    return text, "32" if narrow else "64"


def hexa(v: int) -> str:
    return f"0x{v:x}" if v > 9 else str(v)


def operands(ops: str, lea: bool = False, wrap: bool = False) -> str:
    """The guest's operand text as the host's: registers, then the memory operand."""
    held = []

    def mem(m):
        held.append(address(m.group(1), lea, wrap)[0])
        return f"[@{len(held) - 1}]"

    ops = SEG.sub("", ops)
    if "fs:" in ops:
        def fs(m):
            d = number(m.group(1))
            held.append("r14" + (f" + {hexa(d)}" if d else ""))
            return f"[@{len(held) - 1}]"
        ops = re.sub(r"fs:\[([^\]]*)\]", fs, ops)
    ops = MEM.sub(lambda m: m.group(0) if m.group(1).startswith("@") else mem(m), ops)
    ops = re.sub(r"\besp\b", "r15d", ops)
    ops = re.sub(r"\bsp\b", "r15w", ops)
    for k, text in enumerate(held):
        ops = ops.replace(f"[@{k}]", f"[{text}]")
    return ops


PUSHED, POPPED = "lea r15d, [r15 - 4]", "lea r15d, [r15 + 4]"


def after_call(ret: int, keep: bool) -> list[str]:
    if not keep:
        return [f"cmp r8d, {hexa(ret)}", "jne EXIT"]
    back = -ret & 0xFFFFFFFF
    back = back - 0x100000000 if back & 0x80000000 else back
    return ["mov r9, rcx", f"lea ecx, [r8 {'-' if back < 0 else '+'} {hexa(abs(back))}]", "jecxz +8", "mov ecx, r9d", "jmp EXIT", "mov ecx, r9d"]


def expected(ins: tuple, keep: bool) -> list[str] | None:
    """The host text for a guest instruction (address, size, mnemonic, operands); None: it must be the hand-over to the
    lifted function."""
    addr, size, m, ops = ins
    m = DROP_PREFIX.sub("", m)
    ret = addr + size
    if m == "push":
        if ops in WIDE:
            return [f"mov dword ptr [r15 - 4], {'r15d' if ops == 'esp' else ops}", PUSHED]
        if "[" in ops:
            return [f"mov r8d, {operands(ops)}", "mov dword ptr [r15 - 4], r8d", PUSHED]
        if ops in ("cs", "ds", "es", "ss", "fs", "gs"):
            return None
        return [f"mov dword ptr [r15 - 4], {hexa(number(ops) & 0xFFFFFFFF)}", PUSHED]
    if m == "pop":
        if ops == "esp":
            return ["mov r15d, dword ptr [r15]"]
        if ops in WIDE:
            return [f"mov {ops}, dword ptr [r15]", POPPED]
        if "[" in ops:
            if re.search(r"\[esp\b", ops):  # the address is computed after the pop
                inside = MEM.search(ops).group(1)
                d = number(re.sub(r"\s", "", inside[3:]) or "0") + 4 if "*" not in inside else None
                return None if d is None else ["mov r8d, dword ptr [r15]", f"mov dword ptr [r15{' + ' + hexa(d) if d else ''}], r8d", POPPED]
            return ["mov r8d, dword ptr [r15]", f"mov {operands(ops)}, r8d", POPPED]
        return None
    if m == "call":
        if "[" in ops or ops in WIDE:
            load = f"mov r8d, {operands(ops)}"
            return [load, "mov r9, qword ptr [r12 + r8*8]", f"mov dword ptr [r15 - 4], {hexa(ret)}", PUSHED, "call r9", *after_call(ret, keep)]
        if not ops.startswith("0x"):
            return None
        return [f"mov dword ptr [r15 - 4], {hexa(ret)}", PUSHED, f"call ={number(ops):x}", *after_call(ret, keep)]
    if m == "ret":
        n = 4 + (number(ops) if ops else 0)
        return ["mov r8d, dword ptr [r15]", f"lea r15d, [r15 + {hexa(n)}]", "ret"]
    if m == "leave":
        return ["mov r8d, dword ptr [rbp]", "lea r15d, [rbp + 4]", "mov ebp, r8d"]
    if m == "jmp" and ("[" in ops or ops in WIDE):
        return [f"mov r8d, {operands(ops)}", "jmp qword ptr [r12 + r8*8]"]
    if m in ("jecxz", "loop", "loope", "loopne"):
        return [f"{m} +2", "jmp +5", f"jmp ={number(ops):x}"]
    if m.startswith("j"):
        return [f"{m} ={number(ops):x}"] if ops.startswith("0x") else None
    if m in ("cld", "std"):
        return [m, f"mov byte ptr [r13 + 0x2a], {int(m == 'std')}"]
    if m in ("int3", "int", "int1", "cpuid", "xgetbv", "rdtsc", "rdtscp", "pushfd", "popfd", "pushal", "popal", "fnstenv", "fldenv",
             "fnsave", "frstor", "fxsave", "fxrstor", "hlt", "in", "out", "insb", "outsb", "insd", "outsd", "iretd", "enter",
             "into", "salc", "les", "lds", "bound", "arpl", "aam", "aad", "aaa", "aas", "daa", "das", "sysenter", "ud2"):
        return None
    if re.search(r"\b[cdefgs]s\b(?!:)", ops) and m == "mov":
        return None
    high = next((h for h in HIGH if re.search(rf"\b{h}\b", ops)), None)
    if high and re.search(r"\[esp\b", ops):
        full, host = HIGH[high], operands(ops)
        if m == "mov" and ops.startswith(high):
            return [f"movzx r8d, {host.split(', ', 1)[1]}", f"rorx {full}, {full}, 8", f"mov {LOW[full]}, r8b", f"rorx {full}, {full}, 0x18"]
        return [f"rorx r8d, {full}, 8", f"{m} {re.sub(rf'{high}', 'r8b', host)}"]
    if m.split()[-1] in STRINGS:
        return ["string " + m]
    return [f"{m} {operands(ops, m == 'lea', m in ('bt', 'bts', 'btr', 'btc') and ops.split(', ')[-1] in WIDE)}".strip()]


STRINGS = frozenset(f"{op}{w}" for op in ("movs", "stos", "lods", "cmps", "scas") for w in "bwd")


def host_text(addr: int, at: int, end: int) -> list[str]:
    out = []
    code, exits = S["code"], {v: k for k, v in translate.ISLANDS.items()}
    pos = at
    for a, size, m, ops in S["md64"].disasm_lite(code[at:end], at):
        pos = a + size
        if m == "nop" and out and out[-1] != "" and pos >= end - 0:
            out.append("nop")
            continue
        if (m.startswith(("j", "loop")) or m == "call") and ops.startswith("0x") or (m.startswith("j") and ops.isdigit()):
            t = number(ops)
            if t in exits:
                name = {translate.encode.EXIT: "EXIT", translate.encode.FALLBACK: "FALLBACK", translate.encode.PROBE: "PROBE"}[exits[t]]
                out.append(f"{m} {name}")
            elif m in ("jecxz", "loop", "loope", "loopne") or (m == "jmp" and out and out[-1].startswith(("jecxz", "loop"))):
                out.append(f"{m} +{t - pos}")
            else:
                g = S["guest_of"].get(t)
                if g is None:  # a guest address without code: mov r8d, target; jmp EXIT
                    stub = list(S["md64"].disasm_lite(code[t:t + 11], t))
                    if len(stub) == 2 and stub[0][3].startswith("r8d, ") and stub[1][2] == "jmp" and number(stub[1][3]) in exits:
                        g = number(stub[0][3][5:])
                out.append(f"{m} ={g:x}" if g is not None else f"{m} ?{t:x}")
            continue
        if m.split()[-1] in STRINGS or m.split()[-1] in ("movsq",):
            out.append("string " + m)
            continue
        out.append(f"{m} {ops}".strip())
    if pos != end:
        out.append(f"<{end - pos} bytes undecoded>")
    return out


def same(want: str, got: str) -> bool:
    if want == got:
        return True
    # capstone prints an absolute address and a sign differently in the two modes: compare them as 32-bit numbers
    def norm(t):
        t = re.sub(r"\[(-?0x[0-9a-f]+|-?\d+)\]", lambda m: f"[{number(m.group(1)) & 0xFFFFFFFF:x}]", t)
        t = re.sub(r", (-?(?:0x[0-9a-f]+|\d+))$", lambda m: f", {number(m.group(1)) & 0xFFFFFFFF:x}", t)
        return re.sub(r"\s+", " ", t.replace("xmmword ptr ", "").replace("ptr ", ""))
    return norm(want) == norm(got)


def _code(span) -> tuple[Counter, list[str]]:
    lo, hi = span
    guest, host, image, code_end = S["guest"], S["host"], S["image"], len(S["code"])
    counts, bad = Counter(), []
    for k in range(lo, hi):
        a, at = int(guest[k]), int(host[k])
        end = int(host[k + 1]) if k + 1 < len(host) else code_end
        ins = next(S["md32"].disasm_lite(image[a - IMAGE_BASE:a - IMAGE_BASE + 16], a, 1), None)
        got = host_text(a, at, end)
        if k + 1 == len(host) and "int3" in got:  # the exits of the targets without code come after its padding
            got = got[:got.index("int3")]
        if a in S["entries"]:
            if got[:1] != [POLL]:
                bad.append(f"{a:08x}: no poll at a function's entry")
            got = got[1:]
        if a in S["probes"]:
            if got[:2] != [f"mov r8d, {hexa(S['probes'][a])}", "call PROBE"]:
                bad.append(f"{a:08x}: no probe")
            got = got[2:]
        keep = "mov r9, rcx" in got
        if keep != (ins[2].endswith("call") and translate.reads_flags(a + ins[1])):
            bad.append(f"{a:08x}: {'keeps' if keep else 'loses'} the flags after its return")
        want = expected(ins, keep)
        if want is None:
            want = [f"mov r8d, {hexa(a)}", "jmp FALLBACK"]
            counts["lifted"] += 1
        n = len(want)
        rest = got[n:]
        nxt = a + ins[1]
        falls = not (ins[2].split()[-1] in ("ret", "jmp") or want[-1] == "jmp FALLBACK")
        if rest and rest[0] == f"jmp ={nxt:x}":
            rest, falls = rest[1:], False
        elif falls and not (k + 1 < len(guest) and int(guest[k + 1]) == nxt):
            bad.append(f"{a:08x}: control does not go on at {nxt:08x}")
        if any(r not in ("nop", "int3") and not r.startswith("nop ") for r in rest):
            bad.append(f"{a:08x} {ins[2]} {ins[3]}: more code than expected: {rest}")
        elif rest and falls and "int3" in rest:
            bad.append(f"{a:08x}: control falls into padding")
        if len(got) < n or not all(same(w, g) for w, g in zip(want, got)):
            bad.append(f"{a:08x} {ins[2]} {ins[3]}: want {want}, got {got[:n]}")
        counts["checked"] += 1
        counts["instructions of one"] += n == 1
        if len(bad) > 200:
            break
    return counts, bad


def _entries(chunk) -> list[int]:
    return [a for a in chunk if translate.reads_flags(a)]


def flags_not_set(entry: int) -> int:
    """The flags the function at entry may return without having written them; all of them when it calls anything."""
    todo, seen, out = [(entry, translate.ALL_FLAGS)], set(), 0
    while todo:
        addr, live = todo.pop()
        if (addr, live) in seen:
            continue
        seen.add((addr, live))
        _, writes, kind, target, size = translate.flag_effect(addr)
        live &= ~writes
        if kind == "end":
            return translate.ALL_FLAGS
        if kind == "ret":
            out |= live
            continue
        if kind in ("branch", "jump"):
            todo.append((target, live))
        if kind != "jump":
            todo.append((addr + size, live))
    return out


def referenced(addr: int) -> bool:
    """Whether any byte position of the image holds addr as a dword or a call (e8) to it."""
    image = load_image()
    if image.find(struct.pack("<I", addr)) >= 0:
        return True
    raw = np.frombuffer(image, np.uint8)
    at = np.nonzero(raw[:-5] == 0xE8)[0].astype(np.int64)
    rel = sum(raw[at + 1 + k].astype(np.int64) << (8 * k) for k in range(4))
    return bool(np.any((IMAGE_BASE + at + 5 + rel) & 0xFFFFFFFF == addr))


def build_test() -> Path:
    """test_x64.exe, linked against this checkout's lifted.dll (build_live.py)."""
    import build_live  # noqa: PLC0415
    import toolchain  # noqa: PLC0415
    out, live = translate.OUT.parent, build_live.LIVE_DIR
    toolchain.run_tool(["ml64", "/nologo", "/c", f"/Fo{out / 'x64_stubs.obj'}", str(live / "x64_stubs.asm")], cwd=out)
    toolchain.run_tool(["cl", "/nologo", "/std:c17", "/TC", "/W3", "/O2", "/Z7", "/guard:cf-", "/GS-", "/D_CRT_SECURE_NO_WARNINGS",
                        "/DLIVE_X64", f"/I{toolchain.RUNTIME_DIR}", f"/Fo{out / 'test_x64.obj'}", f"/Fe{out / 'test_x64.exe'}",
                        str(live / "test_x64.c"), "/link", "/INCREMENTAL:NO", "/DEBUG", "/STACK:16777216",
                        str(build_live.OUT / "lifted.lib"), str(out / "x64_stubs.obj")], cwd=out)
    return out / "test_x64.exe"


def core_mask(performance: bool) -> int:
    """The affinity mask of the processor's performance or efficiency cores; of all it has when they are alike."""
    import ctypes  # noqa: PLC0415
    size = ctypes.c_ulong(0)
    info = ctypes.windll.kernel32.GetSystemCpuSetInformation
    info(None, 0, ctypes.byref(size), None, 0)
    buf = ctypes.create_string_buffer(size.value)
    if not info(buf, size, ctypes.byref(size), None, 0):
        raise SystemExit("GetSystemCpuSetInformation failed")
    cpus, at = [], 0
    while at < size.value:  # SYSTEM_CPU_SET_INFORMATION: Size, Type, Id, Group, LogicalProcessorIndex, ..., EfficiencyClass
        cpus.append((buf.raw[at + 18], buf.raw[at + 14]))
        at += struct.unpack_from("<I", buf.raw, at)[0]
    want = (max if performance else min)(c for c, _ in cpus)
    return sum(1 << n for c, n in cpus if c == want)


def run_test(what: str, file: Path, jobs: int, rounds: int, seed: int, limit: int, performance: bool = False, address: int = 0,
             build: bool = True, cases: Path | None = None) -> int:
    """Runs test_x64.exe in jobs processes below normal priority, each on its part of the image."""
    import ctypes  # noqa: PLC0415
    import os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import tempfile  # noqa: PLC0415

    import build_live  # noqa: PLC0415
    t0 = time.perf_counter()
    exe, live = build_test() if build else translate.OUT.parent / "test_x64.exe", build_live.OUT
    env = {**os.environ, "PATH": f"{live};{os.environ['PATH']}"}
    parts, cov = jobs * max(limit, 1), [file.parent / f"cov_{os.getpid()}_{k}.bin" for k in range(jobs)]
    out = [tempfile.TemporaryFile() for _ in range(jobs)]  # noqa: SIM115 - a pipe read later would hold its process up
    runs = [subprocess.Popen([str(exe), str(live / "image.bin"), str(file), str(build_live.stack_bytes_table()), what, str(k),
                              str(parts), str(rounds), str(seed), f"{address:x}", str(int(performance)), str(cov[k]), *([str(cases)] if cases else [])],
                             env=env, stdout=out[k], stderr=out[k], creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
            for k in range(jobs)]
    cpus = [n for n in range(64) if core_mask(performance) >> n & 1]
    for k, run in enumerate(runs):  # each on one processor: cpuid tells which one it runs on
        if not ctypes.windll.kernel32.SetProcessAffinityMask(int(run._handle), ctypes.c_size_t(1 << cpus[(os.getpid() // 4 + k) % len(cpus)])):
            raise SystemExit("SetProcessAffinityMask failed")
    total, nested, lines, failed, rows = Counter(), Counter(), [], 0, {}
    for run, said in zip(runs, out):
        run.wait()
        said.seek(0)
        text = said.read().decode(errors="replace")
        failed |= run.returncode not in (0, 1)
        lines += [line for line in text.splitlines() if line.startswith(("DIFF", "HANG", "NAN", "cases:"))]
        for line in text.splitlines():
            if line.startswith("nest:"):
                words = line.split()[1:]
                nested.update({k: int(v) for k, v in zip(words[::2], words[1::2])})
            if line.startswith("ROW"):
                _, entry, *numbers = line.split()
                rows[entry] = np.array(numbers, np.int64) + rows.get(entry, 0)
        hit = re.search(r"tested .*", text)
        words = hit.group(0).replace(" of ", " all ").split() if hit else []
        total.update({k: int(v) for k, v in zip(words[::2], words[1::2])})
        if run.returncode not in (0, 1):
            print(f"  part ended with {run.returncode & 0xFFFFFFFF:#x}: {text.strip()[-600:]}")
    covered, ran = "", None
    if what in ("calls", "nest", "bench", "cases") and not failed:
        ran = np.bitwise_or.reduce([np.fromfile(p, np.uint8) for p in cov])
        covered = f", {int(ran.sum())} of {len(ran)} lifted instructions ran"
    if what == "step" and not failed:
        ran = np.bitwise_or.reduce([np.fromfile(p, np.uint8) for p in cov])
        covered = f", {int(ran.sum())} of {len(ran)} instructions ran to their end both ways with one result"
    for p in cov:
        p.unlink(missing_ok=True)
    print(f"{what}: " + ", ".join(f"{k} {total[k]}" for k in ("tested", "same", "faulted", "formless", "wild", "left-out", "leaf", "nan",
                                                               "landed", "host", "env", "probed", "differences"))
          + f"{covered} ({time.perf_counter() - t0:.1f} s, {jobs} processes, {rounds} rounds, seed {seed})")
    for line in sorted(lines)[:60]:
        print("  " + line)
    if what in ("calls", "nest") and not address and not limit:  # a run from each probe has it hit
        failed |= total["probed"] < 8 * rounds * len(translate.live_probes.load_defaults())
    if what == "nest":
        print("  imports, both ways together: " + ", ".join(f"{k} {v}" for k, v in nested.items()))
        failed |= not all(nested.values())
    if what == "bench":
        runs, steps, lifted, x64 = rows["00000000"][:4]
        print(f"  {runs} runs of {steps} instructions: lifted {lifted / steps:.2f}, x64 {x64 / steps:.2f} time-stamp cycles per instruction")
    if what == "cases":
        print("  entry     calls  instructions   cycles per call: lifted       x64  stand-in   lifted/x64  returned faulted left strayed")
        for entry, w in sorted(rows.items(), key=lambda r: -r[1][2]):
            n = max(int(w[0]), 1)
            print(f"  {entry} {w[0]:6d} {w[1] / n:13.0f} {w[2] / n:25.0f} {w[3] / n:9.0f} {w[4] / n:9.0f} {w[2] / max(w[3], 1):12.2f}"
                  f" {w[5]:9d} {w[6]:7d} {w[7]:4d} {w[8]:7d}")
    if what == "step":  # nothing but the instructions without an x64 form may be handed back where the lifted code goes on
        forms = sum(n for _, n in json.loads(file.with_suffix(".json").read_text(encoding="utf-8"))["fallback"])
        if total["formless"] > forms * rounds:
            print(f"  {total['formless']} instructions handed back, and only {forms} have no x64 form")
            failed = 1
    bad = failed or total["differences"] or not total["same"]
    if not bad and ran is not None and what != "bench":
        keep_compared(file, what, ran, seed)
    return 1 if bad else 0


def _wrong(name: str, change) -> None:
    """Replaces encode.<name> by change(the original)."""
    setattr(translate.encode, name, change(getattr(translate.encode, name)))


def _wrong_jump(real):
    def encoded(raw, addr, keep):
        out = real(raw, addr, keep)
        if out.jump and raw[0] == 0x74:  # je: jne
            out.jump = (bytes((out.jump[0][0] ^ 1,)), out.jump[1][:-1] + bytes((out.jump[1][-1] ^ 1,)), out.jump[2])
        return out
    return encoded


# name: (what the translator does wrong, the run that must find it)
MUTANTS = {
    "pop moves esp by 8": (lambda: _wrong("LEA_POP", lambda b: b[:-1] + b"\x08"), "step"),
    "push stores a slot too low": (lambda: _wrong("STORE_R8", lambda b: b[:-1] + b"\xf8"), "step"),
    "no 32-bit wrap": (lambda: _wrong("with_modrm", lambda f: lambda *a, **k: f(*a, **k).replace(b"\x67", b"\x3e", 1)), "step"),
    "je is jne": (lambda: _wrong("translate", _wrong_jump), "step"),
    "a return is not checked": (lambda: _wrong("return_check", lambda f: lambda nxt, keep: (
        f(nxt, keep)[0].replace(b"\x0f\x85", b"\x0f\x80"), f(nxt, keep)[1])), "calls"),
    "flags lost after a return": (lambda: _wrong("return_check", lambda f: lambda nxt, keep: f(nxt, False)), "calls"),
}


def _init_mutant(name: str, *args) -> None:
    """In a process of translate.py's pool, whose translate is its own."""
    translate._init(*args)
    MUTANTS[name][0]()


def mutants(jobs: int, only: str, build: bool) -> int:
    import contextlib  # noqa: PLC0415
    import functools  # noqa: PLC0415
    import io  # noqa: PLC0415
    real, missed = translate._init, []
    if build:
        build_test()
    for k, (name, (_, run)) in enumerate(MUTANTS.items()):
        if not re.search(only, name):
            continue
        file, found = translate.OUT.with_name(f"mutant_{k}.bin"), []
        translate._init = functools.partial(_init_mutant, name)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                translate.main(["--jobs", str(jobs), "--out", str(file)])
        finally:
            translate._init = real
        for argv in (["code", "--limit", "20"], [run, "--no-build", "--rounds", "2", "--limit", "4"]):
            if name == "flags lost after a return":
                argv = argv[:1] if argv[0] == "code" else ["calls", "--no-build", "--rounds", "40", "--address", "116bc9ef"]
            with contextlib.redirect_stdout(io.StringIO()):
                if main([*argv, "--jobs", str(jobs), "--file", str(file)]) != 0:
                    found.append(argv[0])
        print(f"{name}: " + (f"found by {' and '.join(found)}" if len(found) == 2 else f"only found by {found}"), flush=True)
        missed += [name] if len(found) != 2 else []
        for p in (file, file.with_suffix(".json")):
            p.unlink(missing_ok=True)
    return 1 if missed else 0


def spans(guest: np.ndarray):
    """(function, the indexes of its instructions in the translation), in the order of lifted.dll's table and of the bits
    of a coverage file."""
    for f in translate.all_functions():
        yield f.addr, np.concatenate([np.arange(*np.searchsorted(guest, np.array((lo, hi), np.uint32))) for lo, hi in f.ranges])


def guest_addresses(file: Path) -> np.ndarray:
    data = file.read_bytes()
    n, guest_at = translate.HEADER.unpack_from(data)[4:6]
    return np.frombuffer(data, np.uint32, n, guest_at)


def compared_dir(file: Path) -> Path:
    """The folder of what was compared on this translation and this lifted.dll; what others left there is removed."""
    import build_live
    with open(build_live.OUT / "lifted.dll", "rb") as f:
        head = f.read(4096)
    linked = head[int.from_bytes(head[0x3c:0x40], "little") + 8:][:4].hex()  # the PE time stamp: with /Brepro a hash of the contents
    build = f"{json.loads(file.with_suffix('.json').read_text(encoding='utf-8'))['stamp']} {linked}"
    folder, mark = file.parent / "compared", file.parent / "compared" / "build.txt"
    if not mark.is_file() or mark.read_text(encoding="utf-8") != build:
        folder.mkdir(exist_ok=True)
        for old in folder.glob("*.bin"):
            old.unlink()
        mark.write_text(build, encoding="utf-8")
    return folder


def keep_compared(file: Path, what: str, ran: np.ndarray, seed: int) -> None:
    """What a run without a difference compared, for `left`: a byte per instruction of the translation."""
    guest = guest_addresses(file)
    if what != "step":  # calls, nest, cases: a byte per instruction of lifted.dll's functions
        lifted, ran, at = ran, np.zeros(len(guest), np.uint8), 0
        for _, k in spans(guest):
            ran[k] |= lifted[at:at + len(k)]
            at += len(k)
        if at != len(lifted):
            raise SystemExit(f"{at} instructions in the functions, {len(lifted)} in lifted.dll")
    ran.tofile(compared_dir(file) / f"{what}_{seed}_{time.time_ns()}.bin")


def left(file: Path, live_cov: Path | None) -> int:
    """How much of the code the runs since the last build compared, and of what a live run executed (live.exe --cov-out)."""
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from live_verify import read_live_cov
    guest, runs = guest_addresses(file), sorted(compared_dir(file).glob("*.bin"))
    if not runs:
        print("nothing compared since the last build: run step, calls, nest or cases first")
        return 1
    by = {what: np.bitwise_or.reduce([np.fromfile(p, np.uint8) for p in runs if p.name.startswith(what)] or [np.zeros(len(guest), np.uint8)])
          for what in ("step", "calls", "nest", "cases")}
    alone, whole = by["step"] != 0, (by["calls"] | by["nest"] | by["cases"]) != 0
    want = {"the code": np.ones(len(guest), bool)}
    if live_cov is not None:
        cov, ran = read_live_cov(live_cov)[0], np.zeros(len(guest), bool)
        for entry, k in spans(guest):
            if entry in cov:
                n, bits, _ = cov[entry]
                if len(k) != n:
                    raise SystemExit(f"{entry:08x}: {n} instructions in {live_cov}, {len(k)} here: the run of another build")
                ran[k[np.unpackbits(np.frombuffer(bits.to_bytes((n + 7) // 8, "little"), np.uint8), bitorder="little")[:n] == 1]] = True
        want[f"what the run of {live_cov} executed"] = ran
    for what, ran in want.items():
        n = int(ran.sum())
        print(f"{what}: {n} instructions, {int((ran & alone).sum())} compared alone, {int((ran & whole).sum())} in whole functions, "
              f"{int((ran & (alone | whole)).sum())} ({100 * (ran & (alone | whole)).sum() / n:.3f}%) in either way ({len(runs)} runs)")
    md, image, kinds = Cs(CS_ARCH_X86, CS_MODE_32), load_image(), {}
    rest = guest[ran & ~alone & ~whole]
    for a in map(int, rest):
        i = next(md.disasm(bytes(image[a - IMAGE_BASE:a - IMAGE_BASE + 15]), a))
        kinds.setdefault(i.mnemonic + (" [memory]" if "[" in i.op_str else ""), []).append(f"{a:08x}")
    print(f"  the other {len(rest)}:")
    for kind, at in sorted(kinds.items(), key=lambda k: -len(k[1]))[:25]:
        print(f"    {len(at):7d} {kind:24s} {' '.join(at[:6])}")
    return 0


def build_live_test() -> Path:
    """test_x64_live.exe, linked as build_live.build_exe links live.exe, beside the lifted.dll of the last build."""
    import build_live
    import build_lua
    import toolchain
    out, exe = build_live.OUT, build_live.OUT / "test_x64_live.exe"
    toolchain.run_tool(["ml64", "/nologo", "/c", f"/Fo{out / 'x64_stubs.obj'}", str(build_live.LIVE_DIR / "x64_stubs.asm")], cwd=out)
    toolchain.run_tool(["cl", *build_live.EXE_CFLAGS, "/DLIVE_LUA_BIND", "/DLIVE_X64", f"/I{toolchain.RUNTIME_DIR}",
                        f"/Fo{out / 'test_x64_live.obj'}", f"/Fe{exe}", str(build_live.LIVE_DIR / "test_x64_live.c"), "/link",
                        "/INCREMENTAL:NO", f"/STACK:{build_live.STACK}", str(out / "lifted.lib"), str(out / "lua_bind.obj"),
                        str(build_lua.ensure()), str(out / "x64_stubs.obj")], cwd=out)
    return exe


def record_words(path: Path) -> np.ndarray:
    """The dwords of a memory record (live_main.c write_regions), without its header and its class byte per dword."""
    raw = path.read_bytes()
    n, out = int.from_bytes(raw[20:24], "little"), []
    at = 24 + 8 * n
    for size in np.frombuffer(raw, np.uint32, 2 * n, 24)[1::2]:
        out.append(np.frombuffer(raw, np.uint32, int(size) // 4, at))
        at += int(size) + int(size) // 4
    if at != len(raw):
        raise SystemExit(f"{path}: {len(raw)} bytes, its regions take {at}")
    return np.concatenate(out)


def same_records(folder: Path) -> int:
    """Two lifted and two translated runs of the same work, --record: the import calls with their return addresses, and the
    image's writable memory where it is the same in both runs of a kind."""
    traces = {name: (folder / f"{name}.trace").read_bytes() for name in ("l1", "l2", "x1", "x2")}
    words = {name: record_words(folder / f"{name}.mem") for name in traces}
    varies = [words[a] != words[b] for a, b in (("l1", "l2"), ("x1", "x2"))]
    differ = int((~varies[0] & ~varies[1] & (words["l1"] != words["x1"])).sum())
    bad = len(set(traces.values())) != 1 or not traces["l1"] or differ != 0
    print(f"record: {len(traces['l1']) // 8} import calls, {'the same' if len(set(traces.values())) == 1 else 'NOT THE SAME'} in all four "
          f"runs; of {len(words['l1'])} dwords of the image's data {differ} differ between lifted and x64, {int(varies[0].sum())} vary between "
          f"two lifted runs and {int(varies[1].sum())} between two of x64")
    return int(bad)


# The bodies of test_x64_live.c that crash the host, and what the report of each has to hold.
CRASHES = {"crash": ("exception c0000005", "the guest's main thread", "KERNEL32.dll!GetLastError"),
           "hostfault": ("exception c0000005", "access: write of 0000000000000010", "not a guest thread"),
           "overflow": ("exception c00000fd", "the guest's main thread", "KERNEL32.dll!GetLastError")}

# What the 'player' body of test_x64_live.c has to print: its two runs share the shims, so comparing them alone would
# pass a shim that is wrong in both.
PLAYER = ("[t] C runtime: 1 0 1",
          "[t] player: a relative write: fopen_s 0, the file in the profile 1, in the game folder 0",
          "[t] player: a write elsewhere: fopen_s 13, the file 0, stopping 0",
          "[t] stream 00000000, picture 00000000, handle 00000000, bitmap 24: 2 by 1, pixels 00000000, stream released 0",
          "[t] InitOnceExecuteOnce 1 1, its function ran 1 times",
          "exit code 0")

def crash_report(folder: Path, want: tuple[str, ...]) -> tuple[int, list[str]]:
    """(1 when the crash did not leave one report holding want and a minidump, the line that says what it left)."""
    reports, dumps = sorted(folder.glob("crash_*.txt")), sorted(folder.glob("crash_*.dmp"))
    text = reports[0].read_text(encoding="utf-8", errors="replace") if reports else ""
    missing = [part for part in (*want, "host module: ", "minidump: ") if part not in text]
    dumped = len(dumps) == 1 and dumps[0].read_bytes()[:4] == b"MDMP"
    bad = len(reports) != 1 or bool(missing) or not dumped
    return int(bad), [f"crash report: {len(reports)}, minidump {'yes' if dumped else 'NO'}"
                      + (f", without {missing}" if missing else "")]

def live(build: bool) -> int:
    """live.exe's own code around single functions of the C runtime (test_x64_live.c): lifted, translated, translated
    with a guest call nested in every import, with --one-wait 1 and with --import-fast 0, the end by _exit and by a shim that crashes both ways, and with a record that
    ends at a guest address, twice each. They run side by side. Each --x64 1 run must say that it entered translated
    code, and no other may."""
    import os
    import shutil
    import subprocess
    import tempfile
    from image import IMAGE_PATH
    exe = build_live_test() if build else GENERATED / "live" / "test_x64_live.exe"
    runs = {"lifted": ("0", "", []), "x64": ("1", "", []), "x64, nested": ("1", "", ["--selftest-reenter", "1"]),
            **{f"{name}, one wait": (x64, "", ["--one-wait", "1"]) for name, x64 in (("lifted", "0"), ("x64", "1"))},
            "x64, shared counts": ("1", "", ["--import-fast", "0"]),
            **{f"{name}, {body}": (x64, body, []) for body in ("exit", "crash", "player", "hostfault", "overflow") for name, x64 in (("lifted", "0"), ("x64", "1"))}}
    folder, started, said, bad = Path(tempfile.mkdtemp(prefix="x64_live_")), {}, {}, 0
    for name in ("l1", "l2", "x1", "x2"):
        runs[f"{'x64' if name[0] == 'x' else 'lifted'}, record {name[1]}"] = (str(int(name[0] == "x")), "record", ["--record", str(folder / name)])
    for k, (name, (x64, body, more)) in enumerate(runs.items()):
        profile = folder / str(k)
        profile.mkdir()
        game = IMAGE_PATH.parent
        if body == "player": # its relative write must not reach the installed game's folder when the redirect is broken
            game = folder / f"{k}_game"  # a name that starts with the profile's, and is not inside it (write_inside)
            game.mkdir()
        with open(folder / f"{k}.txt", "wb") as log:
            started[name] = (folder / f"{k}.txt", profile, subprocess.Popen(
                [str(exe), "--image", str(exe.with_name("image.bin")), "--game-dir", str(game), "--profile", str(profile),
                 "--max-insns", "0", "--x64", x64, "--crash-dir", str(profile / "crash"), *more], cwd=exe.parent, env={**os.environ, "X64_LIVE_BODY": body}, stdout=log,
                stderr=subprocess.STDOUT, creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS))
    for name, (log, profile, proc) in started.items():
        try:
            code = proc.wait(timeout=100)
        except subprocess.TimeoutExpired:
            proc.kill()
            code = "none: it did not end in 100 s"
        text = log.read_text(encoding="utf-8", errors="replace").replace(str(profile), "<profile>")
        said[name] = [line for line in text.splitlines() if line.startswith("[t] ")] + [f"exit code {code}"]
        if runs[name][1] in CRASHES:
            report = crash_report(profile / "crash", CRASHES[runs[name][1]])
            said[name] += report[1]
            bad += report[0]
        if runs[name][1] == "player" and said[name] != list(PLAYER):
            bad += 1
            print("\n".join(["  NOT what the player body has to say:", *("       " + line for line in said[name])]))
        print(f"{name}: exit code {code}, {len(said[name])} results" + "".join(
            f"\n  {line}" for line in text.splitlines() if line.startswith(("[ms] ", "x64: entered"))))
        # the C runtime's start-up, before any body: 5 calls and what they return to after imports; none in a lifted run
        entered = [int(n) for n in re.findall(r"^x64: entered (\d+) times", text, re.M)]
        if (min(entered, default=0) > 0) != (runs[name][0] == "1"):
            bad += 1
            print(f"  WRONG CODE: --x64 {runs[name][0]}, and translated code was entered {entered or 'no'} times")
        failed = [line for line in said[name] if "FAILED" in line]  # what a run says of itself, the same both ways or not
        bad += len(failed)
        print("".join(f"  {line}\n" for line in failed), end="")
        reference = said[{"exit": "lifted, exit", "crash": "lifted, crash", "player": "lifted, player", "hostfault": "lifted, hostfault",
                          "overflow": "lifted, overflow", "record": "lifted, record 1"}.get(runs[name][1], "lifted")]
        for a, b in zip(reference + ["(nothing)"] * len(said[name]), said[name] + ["(nothing)"] * (len(reference) - len(said[name]))):
            if a != b:
                bad += 1
                print(f"  DIFF lifted: {a}\n       here:   {b}")
    bad += same_records(folder)
    print(f"live: {bad} differences" + (f"; the logs are in {folder}" if bad else ""))
    if not bad:
        shutil.rmtree(folder)
    return bad != 0


def profile(build: bool) -> int:
    """live_profile.exe (scripts/lift/profile_live.py's sampler) on test_x64_live.exe, translated and busy for a second:
    it must name the translated functions that sort, and the ones the imports are called from, which all are functions of
    the C runtime (from 0x11680000)."""
    import os
    import subprocess
    import tempfile
    import profile_live
    from image import IMAGE_PATH
    exe = build_live_test() if build else GENERATED / "live" / "test_x64_live.exe"
    profile_live.OUT.mkdir(parents=True, exist_ok=True)
    profiler = profile_live.build_profiler(profile_live.ROOT)
    with tempfile.TemporaryDirectory(prefix="x64_profile_") as folder:
        samples = Path(folder) / "samples.tsv"
        run = subprocess.run([str(profiler), str(samples), str(exe.with_name("lifted.dll")), str(exe), "--image", str(exe.with_name("image.bin")),
                              "--game-dir", str(IMAGE_PATH.parent), "--profile", folder, "--max-insns", "0", "--x64", "1"], cwd=exe.parent,
                             env={**os.environ, "X64_LIVE_BODY": "busy"}, capture_output=True, text=True, errors="replace", timeout=100,
                             creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        rows = [line.split("\t") for line in samples.read_text(encoding="utf-8").splitlines()]
    code, imports = Counter(), Counter()
    for row in rows:
        if len(row) == 7 and row[2] == "X":
            code[row[3]] += int(row[4])
        elif len(row) == 7 and row[2] == "R" and row[5].startswith("x64_import"):
            imports[row[6]] += int(row[4])
    known = imports.total() - imports["00000000"]
    # __stricmp_l's loop, and the two functions _errno calls that read its per-thread data (test_x64_live.c busy)
    elsewhere = sum(n for entry, n in imports.items() if 0 < int(entry, 16) < 0x11680000)
    ok = run.returncode == 0 and code.most_common(1)[0][0] == "116d74e3" and known >= 0.9 * imports.total() > 0 and not elsewhere
    print(f"profile: {'passed' if ok else 'FAILED'}: exit code {run.returncode}; translated code {code.most_common(4)}; imports called from "
          f"{imports.most_common(4)}; {elsewhere} of {imports.total()} cycles from outside the C runtime")
    return not ok


# all: what each check runs with, side by side; about a minute on 16 efficiency cores.
ALL = (["code", "--jobs", "10"], ["entries"], ["stop", "--jobs", "2"], ["step", "--jobs", "4"], ["calls", "--jobs", "4", "--rounds", "2"],
       ["nest", "--jobs", "4", "--rounds", "2"], ["native"], ["live"])


def native(what: str, file: Path, rounds: int, seed: int, build: bool, cases: Path) -> int:
    """test_x64.exe native / nativebench, one process; nativebench on the first processor, a performance core here."""
    import ctypes  # noqa: PLC0415
    import os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415

    import build_live  # noqa: PLC0415
    exe, live = build_test() if build else translate.OUT.parent / "test_x64.exe", build_live.OUT
    if what == "nativebench":
        ctypes.windll.kernel32.SetProcessAffinityMask(ctypes.c_void_p(-1), ctypes.c_size_t(1))
    run = subprocess.run([str(exe), str(live / "image.bin"), str(file), str(build_live.stack_bytes_table()), what, "0", "1",
                          str(rounds), str(seed), "0", "1", *([str(cases)] if cases.exists() else [])],
                         env={**os.environ, "PATH": f"{live};{os.environ['PATH']}"}, capture_output=True, text=True, errors="replace")
    lines = (run.stdout + run.stderr).strip().splitlines()
    summary = [line for line in lines if line.startswith(("DIFF", "BENCH", "x64_flags_of", f"{what}: "))]
    print("\n".join(summary if run.returncode == 0 else lines[-30:]))
    return run.returncode != 0


def everything(seed: int, build: bool) -> int:
    """Every check but the slow or special ones (bench, cases, mutants), one line for each."""
    import subprocess
    if build:
        build_test()
        build_live_test()
    t0, bad = time.perf_counter(), []
    runs = [(args[0], subprocess.Popen([sys.executable, __file__, *args, "--no-build", "--seed", str(seed)], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, errors="replace")) for args in ALL]
    for name, proc in runs:
        text = proc.communicate()[0].strip()
        lines = text.splitlines() or ["(no output)"]
        if proc.returncode != 0:
            bad.append(name)
            print(f"{name} FAILED (exit code {proc.returncode}):\n" + "\n".join(lines[-20:]))
        else:
            print(next((line for line in lines if line.startswith(f"{name}: ")), lines[-1])[:300])
    print(f"x64: {', '.join(bad) + ' failed' if bad else 'all passed'} ({time.perf_counter() - t0:.0f} s)")
    return bool(bad)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", nargs="?", choices=("code", "entries", "step", "calls", "nest", "stop", "bench", "cases", "native", "nativebench", "mutants", "live", "profile", "all", "left"), default="code")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0, help="only every Nth block of instructions or functions")
    ap.add_argument("--rounds", type=int, default=1, help="step, calls: random states per instruction or function")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cores", choices=("efficiency", "performance"), default="efficiency", help="step, calls")
    ap.add_argument("--cases", type=Path, default=GENERATED / "native_check" / "cases.bin",
                    help="cases: the calls live.exe --native-capture recorded (scripts/lift/verify_native.py capture)")
    ap.add_argument("--live-cov", type=Path, default=None, metavar="FILE",
                    help="left: count also the instructions this run executed (live.exe --cov-out)")
    ap.add_argument("--only", default="", help="mutants: those whose name this pattern finds")
    ap.add_argument("--no-build", action="store_true", help="step, calls: use the test program as it was built last")
    ap.add_argument("--address", type=lambda v: int(v, 16), default=0, help="step, calls: only this instruction or function")
    ap.add_argument("--file", type=Path, default=translate.OUT)
    args = ap.parse_args(argv)
    if args.what == "profile":
        return profile(not args.no_build)
    if args.what == "left":
        return left(args.file, args.live_cov)
    if args.what == "all":
        return everything(args.seed, not args.no_build)
    if args.what in ("native", "nativebench"):
        return native(args.what, args.file, args.rounds if args.rounds > 1 else 2000, args.seed, not args.no_build, args.cases)
    if args.what == "live":
        return live(not args.no_build)
    if args.what == "mutants":
        return mutants(args.jobs, args.only, not args.no_build)
    if args.what in ("step", "calls", "nest", "stop", "bench", "cases"):
        return run_test(args.what, args.file, args.jobs, args.rounds, args.seed, args.limit, args.cores == "performance", args.address,
                        not args.no_build, args.cases if args.what == "cases" else None)
    t0 = time.perf_counter()
    entries = sorted(f.addr for f in translate.all_functions())
    probes = {a: i for i, a in enumerate(translate.live_probes.load_defaults())}
    n = translate.HEADER.unpack(args.file.open("rb").read(translate.HEADER.size))[4]
    with Pool(args.jobs, _init, (args.file, frozenset(entries), probes)) as pool:
        if args.what == "entries":
            found = {x for part in pool.imap(_entries, [entries[i:i + 500] for i in range(0, len(entries), 500)]) for x in part}
            called = {a for a in found if referenced(a)}
            print(f"{len(entries)} functions: {len(found)} read a flag they are entered with, {len(called)} of them called or "
                  f"pointed to; FLAG_ENTRIES has {len(translate.FLAG_ENTRIES)} ({time.perf_counter() - t0:.1f} s)")
            print("  " + " ".join(f"{a:08x}{'' if a in called else ' (a tail)'}" for a in sorted(found)))
            translate._init(frozenset(entries), probes)
            image, results = load_image(), set()
            for site in json.loads(args.file.with_suffix(".json").read_text(encoding="utf-8"))["flags_read_after_return"]:
                a = int(site, 16)
                direct = image[a - IMAGE_BASE - 5] == 0xE8
                results.add((a + struct.unpack_from("<i", image, a - IMAGE_BASE - 4)[0]) & 0xFFFFFFFF if direct else a)
            unset = {a: flags_not_set(a) for a in translate.FLAG_RESULTS}
            print(f"  returned flags are read after calls of {' '.join(f'{a:08x}' for a in sorted(results))}; "
                  f"flags FLAG_RESULTS may leave unwritten: {unset}")
            return 0 if (called == translate.FLAG_ENTRIES and results == translate.FLAG_RESULTS | translate.NO_RETURN
                         and not any(unset.values())) else 1
        spans = [(i, min(i + 2000, n)) for i in range(0, n, 2000)]
        if args.limit:
            spans = spans[::args.limit]
        counts, bad = Counter(), []
        for c, b in pool.imap_unordered(_code, spans):
            counts.update(c)
            bad += b
    print(f"{counts['checked']} of {n} instructions checked, {counts['instructions of one']} translated to one instruction, "
          f"{counts['lifted']} run lifted, {len(bad)} differences ({time.perf_counter() - t0:.1f} s)")
    for line in sorted(bad)[:40]:
        print("  " + line[:330])
    kinds = Counter(re.sub(r"^[0-9a-f]{8}:? ?", "", b).split(" ")[0] for b in bad)
    if bad:
        print("  by mnemonic: " + ", ".join(f"{k} {v}" for k, v in kinds.most_common(25)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
