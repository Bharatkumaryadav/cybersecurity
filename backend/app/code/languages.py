"""Which language is this? Typical words first, then which real parser understands it best."""
import re
from functools import lru_cache
from importlib import import_module

from tree_sitter import Language, Parser

GRAMMARS = {
    "Python": ("python", "language"), "JavaScript": ("javascript", "language"), "TypeScript": ("typescript", "language_tsx"),
    "Java": ("java", "language"), "C": ("c", "language"), "C++": ("cpp", "language"), "C#": ("c_sharp", "language"),
    "PHP": ("php", "language_php"), "HTML": ("html", "language"), "CSS": ("css", "language"), "Bash": ("bash", "language"),
    "JSON": ("json", "language"), "Go": ("go", "language"), "Ruby": ("ruby", "language"), "Rust": ("rust", "language"),
}
LANGUAGES = [*GRAMMARS, "SQL"]

# (pattern, weight). Each pattern counts once.
MARKERS = {
    "Python": [(r"^\s*def \w+\(.*\)?.*:?\s*$", 2), (r"^\s*(from [\w.]+ )?import [\w., *]+\s*$", 2), (r"^\s*(elif|except|with|for \w+ in|if|while|else|try|class)\b[^{;]*:?\s*$", 1),
               (r"\bprint\s*\(", 1), (r"\b(self|None|True|False|__name__)\b", 1), (r"^\s*print [\"'\w]", 2), (r"\bf[\"']", 1)],
    "JavaScript": [(r"\b(const|let|var) [\w{\[]", 2), (r"\bfunction\b\s*\w*\s*\(", 2), (r"=>", 1), (r"\bconsole\.\w+\(", 2), (r"\b(document|window)\.", 2),
                   (r"\brequire\([\"']", 2), (r"^\s*(import .* from|export (default|const|function)) ?", 2), (r"===", 1)],
    "TypeScript": [(r"^\s*(export )?(interface \w+|type \w+ =|enum \w+)", 3), (r"[\w)]\??: (string|number|boolean|void|any|unknown)\b", 4), (r"\b(const|let) ", 1), (r"\bas (const|string|any)\b", 2)],
    "Java": [(r"\bpublic (static |final |abstract )*(class|void|int|String|interface)\b", 2), (r"\bSystem\.out\.", 3), (r"^\s*import java", 4), (r"\bString\[\] ", 3), (r"\bnew \w+(<.*>)?\(", 1)],
    "C": [(r"^\s*#\s*include\s*<\w+\.h>", 4), (r"\bint main\s*\(", 2), (r"\b(printf|scanf|malloc|strcpy|gets)\s*\(", 2), (r"\bchar\s*\*?\s*\w+\[?", 1)],
    "C++": [(r"^\s*#\s*include\s*<(iostream|string|vector|map|memory|algorithm)>", 5), (r"\bstd::", 4), (r"\b(cout|cin)\s*(<<|>>)", 4), (r"\busing namespace ", 4), (r"\bint main\s*\(", 1)],
    "C#": [(r"^\s*using System", 5), (r"\bConsole\.(Write|Read)", 5), (r"\bnamespace \w+", 2), (r"\bstatic void Main\b", 3)],
    "PHP": [(r"<\?(php|=)", 9), (r"\$_(GET|POST|REQUEST|SESSION|COOKIE)\b", 5), (r"^\s*echo .*;", 1), (r"\$\w+\s*=.*;", 1)],
    "HTML": [(r"<!doctype html", 9), (r"<(html|head|body|div|p|a|form|input|script|h\d|span|img|ul|table|button)\b[^>]*>", 3), (r"</\w+>", 2)],
    "CSS": [(r"^\s*[.#@]?[\w:. >#\[\]=\"*-]+\s*\{\s*$", 1), (r"^\s*[\w-]+\s*:\s*[^;{}()=]+;\s*$", 2), (r"\b(color|margin|padding|display|font-size|background)\s*:", 3)],
    "Bash": [(r"^#!.*\b(ba|z)?sh\b", 9), (r"^\s*(echo|sudo|apt|cd|export|chmod|curl|wget|rm|mkdir|grep|nc|cat) ", 2), (r"\bthen\s*$|^\s*fi\s*$|\bdo\s*$|^\s*done\b", 3), (r"\$\{?\w+", 1), (r"\|\s*(ba|z)?sh\b", 3)],
    "JSON": [(r"\A\s*[\[{]\s*([\"\[{\]}]|\d)", 3), (r"^\s*\"[^\"]+\"\s*:", 2)],
    "Go": [(r"^\s*package \w+\s*$", 5), (r"^\s*func (\(.*\) )?\w+\(", 3), (r":=", 1), (r"\bfmt\.", 3)],
    "Ruby": [(r"^\s*end\s*$", 2), (r"^\s*def \w+[^:]*$", 2), (r"^\s*puts ", 3), (r"^\s*require [\"']", 3), (r"\bdo \|", 3)],
    "Rust": [(r"\bfn \w+", 4), (r"\blet mut ", 4), (r"\bprintln!\(", 5), (r"^\s*use \w+::", 3), (r"\bimpl\b", 1)],
    "SQL": [(r"^\s*(select\b.*\bfrom\b|insert into|update \w+ set|delete from|create (table|database|user)|drop (table|database)|alter table|grant )", 6)],
}


@lru_cache
def parser(name) -> Parser:
    module, function = GRAMMARS[name]
    return Parser(Language(getattr(import_module(f"tree_sitter_{module}"), function)()))


def walk(node):
    """Every node, in reading order, without recursion so deep nesting cannot crash it."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def parse(language, code):
    return parser(language).parse(code.encode()).root_node


def damage(root) -> int:
    """How much of the code the parser could not understand. 0 means it is well formed."""
    if not root.has_error:
        return 0
    return sum(3 if n.is_missing else 3 + n.end_byte - n.start_byte for n in walk(root) if n.is_error or n.is_missing)


def detect(code) -> tuple[str | None, float]:
    sample = code[:20000]
    scores = {}
    for name, marks in MARKERS.items():
        points = sum(w for p, w in marks if re.search(p, sample, re.M | (re.I if name in ("HTML", "SQL") else 0)))
        if points:
            broken = damage(parse(name, sample)) / max(1, len(sample)) if name in GRAMMARS else 0
            scores[name] = points * (1 - 0.6 * min(1, broken * 3))
    if "PHP" in scores and "<?" not in code:
        scores["PHP"] += 0.01
    if not scores:
        return None, 0.0
    ranked = sorted(scores.items(), key=lambda s: -s[1])
    best, top = ranked[0]
    if top < 0.7:
        return None, 0.0
    return best, round(top / (top + (ranked[1][1] if len(ranked) > 1 else 0) * 0.6 + 0.5), 2)
