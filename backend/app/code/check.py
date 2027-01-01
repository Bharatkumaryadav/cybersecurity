"""Finds mistakes and dangers in pasted code, and writes a corrected version."""
import ast
import builtins
import difflib
import json
import keyword
import re
import time
import warnings

from pyflakes import checker, messages

from .explain import about, explain
from .languages import GRAMMARS, LANGUAGES, damage, detect, parse, walk
from .rules import RULES

MAX_FIXES, MAX_SECONDS = 25, 5
KEYWORDS = {
    "Python": [*keyword.kwlist, "print", "range", "input"],
    "JavaScript": "function return const let var if else while for class new switch case break continue try catch finally throw import export async await typeof".split(),
    "Java": "public private protected static void class interface return if else while for new int String boolean double final try catch import package extends implements".split(),
    "C": "int char void return if else while for struct float double include switch case break".split(),
}
KEYWORDS |= {"TypeScript": KEYWORDS["JavaScript"] + ["interface", "type"], "C++": KEYWORDS["C"] + ["class", "using", "namespace", "public", "private"], "C#": KEYWORDS["Java"] + ["using", "namespace"],
             "PHP": ["echo", *KEYWORDS["JavaScript"]], "Go": "func return if else for package import var type struct range".split(), "Rust": "fn let mut return if else while for struct impl use pub match".split()}
ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def python_error(code):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(code)
    except SyntaxError as e:
        return e
    except (ValueError, RecursionError, MemoryError):
        return SyntaxError("This code is nested too deeply or has characters that are not allowed.")


def badness(language, code) -> int:
    """0 means the code is well formed. Python is judged by Python itself."""
    if language not in GRAMMARS:
        return 0
    d = damage(parse(language, code))
    if language == "Python":
        e = python_error(code)
        # An error further down means the ones above it were solved.
        return 0 if not e else 1 + max(0, code.count("\n") + 1 - (e.lineno or 1)) * 1000 + d
    return d


def _put(code, row, col, text, drop=0):
    lines = code.split("\n")
    lines[row] = lines[row][:col] + text + lines[row][col + drop:]
    return "\n".join(lines)


def _candidates(language, code):
    """Possible repairs for the first syntax mistake: (line, what was wrong, repaired code)."""
    for bad, good in (("“", '"'), ("”", '"'), ("‘", "'"), ("’", "'")):
        if bad in code:
            row = code[: code.index(bad)].count("\n")
            yield row, "Curly quotes instead of straight ones", re.sub("[“”]", '"', re.sub("[‘’]", "'", code))
            break
    lines = code.split("\n")
    rows = []
    if language == "Python" and (e := python_error(code)):
        row = min(max((e.lineno or 1) - 1, 0), len(lines) - 1)
        msg, line, rows = e.msg or "", lines[row], [row]
        content = line.split("#")[0].rstrip()
        if "expected ':'" in msg or re.match(r"\s*(if|elif|else|for|while|def|class|try|except|finally|with)\b[^:]*$", line):
            yield row, "Missing : at the end", _put(code, row, len(content), ":")
        if "Missing parentheses" in msg:
            yield row, "print needs brackets", _put(code, row, 0, re.sub(r"print\s+(.*)", r"print(\1)", content), len(line))
        if "instead of '='" in msg:
            yield row, "= used instead of ==", _put(code, row, 0, re.sub(r"(?<![=!<>])=(?!=)", "==", line, count=1), len(line))
        if "unterminated" in msg and "triple" not in msg:
            quote = line[(e.offset or 1) - 1: e.offset or 1]
            if quote in ("'", '"'):
                for tail in (")", ":", "):", ""):
                    if tail and not content.endswith(tail):
                        continue
                    yield row, "Missing closing quote", _put(code, row, len(content) - len(tail), quote)
                    if not tail and content.count("(") > content.count(")"):
                        yield row, "Missing closing quote and bracket", _put(code, row, len(content), quote + ")")
        if "was never closed" in msg:
            close = {"(": ")", "[": "]", "{": "}"}.get(msg[1:2], ")")
            at = len(content) - content.endswith(":")
            yield row, f"Missing {close}", _put(code, row, at, close)
        if "unmatched" in msg and e.offset:
            yield row, f"Extra {msg.split(chr(39))[1]}", _put(code, row, e.offset - 1, "", 1)
        if "expected an indented block" in msg or "unexpected indent" in msg or "unindent" in msg:
            above = next((x for x in reversed(lines[:row]) if x.strip()), "")
            base = len(above) - len(above.lstrip())
            for depth in ((base + 4,) if above.rstrip().endswith(":") else (base, max(0, base - 4))):
                yield row, "Wrong spacing at the start of the line", _put(code, row, 0, " " * depth + line.lstrip(), len(line))
    root = parse(language, code)
    broken = [n for n in walk(root) if n.is_missing or n.is_error][:6]
    for n in broken:
        if n.is_missing and not n.is_named:
            before = code.encode()[: n.start_byte].decode(errors="ignore")
            at = len(before.rstrip())
            text = "\n}\n" if n.type == "}" and "\n" in code else n.type
            yield before.rstrip().count("\n"), f"Missing {n.type}", code[:at] + text + code[at:].lstrip("\n" if text != n.type else "")
    for n in broken:
        rows += [n.start_point[0], max(0, n.start_point[0] - 1)]
    for row in dict.fromkeys(rows):  # a misspelled keyword nearby?
        for m in re.finditer(r"[A-Za-z_]{3,}", lines[row]) if row < len(lines) else ():
            word = m[0]
            if word not in KEYWORDS.get(language, ()):
                for guess in difflib.get_close_matches(word, KEYWORDS.get(language, ()), 2, 0.75):
                    yield row, f"{word} should be {guess}", _put(code, row, m.start(), guess, len(word))
    if broken and language not in ("Python", "HTML", "Bash", "Ruby"):
        stack = []
        for ch in _blank(language, code, text=True):
            if ch in "([{":
                stack.append({"(": ")", "[": "]", "{": "}"}[ch])
            elif stack and ch == stack[-1]:
                stack.pop()
        if stack:
            yield len(lines) - 1, f"Missing {stack[-1]}", code.rstrip() + ("\n" if stack[-1] == "}" else "") + stack[-1]


def repair(language, code):
    """Fix one mistake at a time. A repair counts only if the parser then understands more of the code."""
    fixes, score, stop = [], badness(language, code), time.monotonic() + MAX_SECONDS
    while score and len(fixes) < MAX_FIXES and time.monotonic() < stop:
        tries = ((row, why, new) for row, why, new in _candidates(language, code) if new != code and time.monotonic() < stop)
        best = min(((badness(language, new), i, row, why, new) for i, (row, why, new) in enumerate(tries)), default=None)
        if not best or best[0] >= score:
            break
        score, _, row, why, code = best
        fixes.append({"line": row + 1, "why": why})
    return code, fixes, score


def _blank(language, code, text=False):
    """Same code with comments (and the inside of quoted text) replaced by spaces, so rules do not match there."""
    data = bytearray(code.encode())
    for n in walk(parse(language, code)) if language in GRAMMARS else ():
        if "comment" in n.type or (text and re.search(r"string_(content|fragment)|^(character|raw_text_content|text)$", n.type)) or (text and language in ("Java", "C#") and n.type == "string_literal"):
            for i in range(n.start_byte, n.end_byte):
                if data[i] not in (10, 34, 39):
                    data[i] = 32
    return data.decode(errors="replace")


def _issue(kind, severity, line, title, why, advice, before="", after=""):
    return {"kind": kind, "severity": severity, "line": line, "title": title, "why": why, "advice": advice, "before": before.strip()[:300], "after": after.strip()[:300]}


def python_names(code):
    """Misspelled or unknown names and unused imports, found by pyflakes."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
        found = checker.Checker(tree).messages
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    known = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)} | {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))} \
        | {a.arg for a in ast.walk(tree) if isinstance(a, ast.arg)} | {x for x in dir(builtins) if x.islower()}
    out = []
    for m in found:
        if isinstance(m, messages.UndefinedName):
            name = m.message_args[0]
            guess = difflib.get_close_matches(name, known - {name}, 1, 0.75)
            out.append((m.lineno, "High", f"{name} is not defined", "Python stops with a NameError here.", f"Did you mean {guess[0]}?" if guess else f"Create or import {name} first.", (rf"\b{re.escape(name)}\b", guess[0]) if guess else None))
        elif isinstance(m, (messages.UnusedImport, messages.UnusedVariable)):
            out.append((m.lineno, "Low", f"{str(m.message_args[0])} is never used", "It does nothing and makes the code harder to read.", "Remove it if you do not need it.", None))
        elif isinstance(m, (messages.IsLiteral, messages.ReturnOutsideFunction, messages.DuplicateArgument, messages.MultiValueRepeatedKeyLiteral)):
            out.append((m.lineno, "Medium", str(m.message % m.message_args), "This probably does not do what you expect.", "Check this line.", None))
    return out


def check(code: str, language: str | None = None) -> dict:
    code = code.replace("\r\n", "\n").replace("\r", "\n").expandtabs(4) if language == "Python" else code.replace("\r\n", "\n").replace("\r", "\n")
    guessed, sure = detect(code)
    chosen = language or guessed
    if not chosen:
        return {"language": None, "sure": 0, "issues": [], "fixed": None, "explanation": [], "about": None, "left": 0}
    original, issues = code.split("\n"), []

    code, repairs, left = repair(chosen, code)
    for r in repairs:
        i = r["line"] - 1
        new = code.split("\n")
        issues.append(_issue("bug", "High", r["line"], r["why"], "The code cannot run like this.", "Fixed in the corrected code.",
                             original[i] if i < len(original) else "", new[i] if i < len(new) else ""))
    if left:
        e = python_error(code) if chosen == "Python" else None
        bad = None if e or chosen == "Python" else next((n for n in walk(parse(chosen, code)) if n.is_error or n.is_missing), None)
        line = (e.lineno or 1) if e else bad.start_point[0] + 1 if bad else 1
        detail = f"{chosen} says: {e.msg}." if e else ""
        if chosen == "JSON":
            try:
                json.loads(code)
            except ValueError as err:
                detail = f"{err}."
        rows = code.split("\n")
        issues.append(_issue("bug", "High", line, f"{chosen} cannot read this line", f"{detail} The mistake is here or just above.".strip(), "I could not correct this one safely. Check brackets, quotes and spelling.", rows[min(line, len(rows)) - 1]))

    lines = code.split("\n")
    views = {"text": _blank(chosen, code).split("\n"), "code": _blank(chosen, code, text=True).split("\n")}
    found = []
    for rule in RULES:
        if rule.langs and chosen not in rule.langs:
            continue
        for i, line in enumerate(views[rule.where]):
            if re.search(rule.pattern, line[:600]):
                found.append((i, rule.kind, rule.severity, rule.title, rule.why, rule.advice, rule.fix, rule.needs))
    if chosen == "Python":
        found += [(line - 1, "bug", sev, title, why, advice, fix, "") for line, sev, title, why, advice, fix in python_names(code)]
    needed, now = [], badness(chosen, code)
    threatened = {f[0] for f in found if f[1] == "threat"}
    for i, kind, sev, title, why, advice, fix, needs in found:
        before = after = lines[i]
        if fix and i not in threatened:  # harmful lines are reported, never "improved"
            new = re.sub(fix[0], fix[1], before)
            if new != before and badness(chosen, "\n".join([*lines[:i], new, *lines[i + 1:]])) <= now:
                lines[i] = after = new
                if needs and not re.search(rf"^\s*{needs}\b", code, re.M) and needs not in needed:
                    needed.append(needs)
        issues.append(_issue(kind, sev, i + 1, title, why, advice, original[i] if i < len(original) else before, after if after != before else ""))
    fixed = "\n".join(lines)
    if needed:
        at = next((i for i, x in enumerate(lines) if x.strip() and not x.startswith("#")), 0)
        if not re.match(r"\s*([\"']{3}|from __future__)", lines[at]):
            fixed = "\n".join([*lines[:at], *needed, *lines[at:]])
    unique = {(x["line"], x["title"]): x for x in issues}
    root = parse(chosen, code) if chosen in GRAMMARS else None
    return {
        "language": chosen, "guessed": guessed, "sure": sure, "left": left and 1, "about": about(root, code),
        "issues": sorted(unique.values(), key=lambda x: (x["kind"] != "threat", ORDER[x["severity"]], x["line"])),
        "fixed": fixed if fixed != "\n".join(original) else None, "explanation": explain(root, code, chosen),
    }
