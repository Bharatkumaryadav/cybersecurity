"""What to look for, line by line.

`where`: "code" looks at code with text and comments blanked out, "text" keeps the text.
`fix`:   (pattern, replacement) applied to the line, or None when a person has to decide.
"""
import re
from dataclasses import dataclass

JS = ("JavaScript", "TypeScript", "HTML")
C = ("C", "C++")
ANY = ()


@dataclass(frozen=True)
class Rule:
    kind: str       # threat = looks harmful on purpose, security = can be attacked, bug = likely mistake
    severity: str
    langs: tuple
    where: str
    pattern: str
    title: str
    why: str
    advice: str
    fix: tuple | None = None
    needs: str = ""  # import line the fix depends on


def _env(quote_call, needs=""):
    return lambda m: f"{m[1]}{m[2]}{quote_call.format(re.sub('[^A-Z0-9]+', '_', m[1].strip().split()[-1].split('.')[-1].upper()))}"


SECRET = r"(\b(?:[\w.]*(?:password|passwd|secret|api_?key|token|private_?key))\b)(\s*=\s*)([\"'])(?!\3)(?!.*(?:example|your|xxx|\*\*\*|<))[^\"']{4,}\3"
SQL = r"(?:SELECT\b.{0,200}\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b"

RULES = [
    # ---------- threats: code that looks made to do harm ----------
    Rule("threat", "Critical", ANY, "text", r"/dev/(tcp|udp)/|\bnc(at)?\b.{0,80}\s-\w*e\s*\S*(sh|cmd)|\bpty\.spawn\(|\bos\.dup2\(.{0,40}fileno",
         "Reverse shell", "This hands control of the computer to someone over the network.", "Do not run it. Delete it, and if it already ran, disconnect that computer and change your passwords."),
    Rule("threat", "Critical", ANY, "text", r"\b(eval|exec|assert|Invoke-Expression|iex)\b.{0,80}(b64decode|base64_decode|atob|FromBase64String|fromhex|gzinflate|marshal\.loads)|base64\s+(-d|--decode|-D)\b.{0,40}\|\s*(ba|z)?sh\b",
         "Hidden code is unpacked and run", "Real programs rarely hide their own code. Malware does it to avoid being noticed.", "Do not run it. Decode the text separately and read what it does first."),
    Rule("threat", "Critical", ("PHP",), "text", r"\b(eval|assert|system|exec|shell_exec|passthru|popen)\s*\(.{0,60}\$_(GET|POST|REQUEST|COOKIE)",
         "Web shell", "Anyone who can open this page can run commands on your server.", "Remove this file, then look for others like it and change the server's passwords."),
    Rule("threat", "Critical", ANY, "text", r"\b(curl|wget)\b.{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|powershell.{0,60}\s-e(nc|ncodedcommand)?\s",
         "Downloads something and runs it at once", "Whoever controls that address controls your computer.", "Download the file first, read it, then run it only if you trust it."),
    Rule("threat", "Critical", ANY, "text", r"\brm\s+-\w*(rf|fr)\w*\s+(--no-preserve-root\s+)?(/|~|\$HOME|/\*)(\s|[\"';)]|$)|\bmkfs\.\w+\s+/dev/|\bdd\b.{0,60}\bof=/dev/(sd|disk|nvme)|:\(\)\s*\{\s*:\|:&\s*\};:",
         "Destroys files or freezes the computer", "This erases a disk or home folder, or floods the computer until it stops.", "Do not run it."),
    Rule("threat", "High", ANY, "text", r"\b(pynput\.keyboard|keyboard\.on_press|GetAsyncKeyState|SetWindowsHookEx)\b|from pynput",
         "Records key presses", "Key loggers collect passwords this way.", "Only keep this if you know exactly why the program needs every key press."),
    Rule("threat", "High", ANY, "text", r"(stratum\+tcp://|\bxmrig\b|coinhive)", "Crypto miner", "It uses your computer to earn money for someone else.", "Do not run it."),
    Rule("threat", "High", ANY, "text", r"(Login Data|/etc/shadow|\.ssh/id_(rsa|ed25519)|Local State|logins\.json).{0,200}|discord(app)?\.com/api/webhooks/\d+",
         "Reads saved passwords or sends data to a chat webhook", "Password stealers do this.", "Check why the program needs it. If you did not write it, do not run it."),

    # ---------- security: can be attacked ----------
    Rule("security", "High", ANY, "text", r"(?i)(f[\"'].{0,80}" + SQL + r".{0,300}\{|[\"'`].{0,80}" + SQL + r".{0,300}([\"']\s*(\+|%|\.\s*\$|\.format\()|\$\{|[\"']?\s*\.\s*\$)|[\"'].{0,20}" + SQL + r".{0,200}\$\w+)",
         "SQL injection", "Text from a user is glued into the database command, so an attacker can change what it does.", "Use placeholders, for example: execute(\"SELECT * FROM users WHERE name = ?\", (name,))."),
    Rule("security", "High", ("Python",), "code", r"\b(?<!\.)eval\(", "eval runs any text as code", "If the text comes from a user, they can run anything.", "Use ast.literal_eval for plain values.",
         (r"(?<![\w.])eval\(", "ast.literal_eval("), "import ast"),
    Rule("security", "High", ("Python",), "code", r"(?<![\w.])exec\(", "exec runs any text as code", "If the text comes from a user, they can run anything.", "Call a normal function instead."),
    Rule("security", "High", (*JS,), "code", r"(?<![\w.])eval\(|\bnew Function\(", "eval runs any text as code", "If the text comes from a user, they can run anything.", "Use JSON.parse for data.", (r"(?<![\w.])eval\(", "JSON.parse(")),
    Rule("security", "High", ("Python",), "code", r"\bos\.(system|popen)\(|\bshell\s*=\s*True", "Command injection", "The command goes through the system shell, so special characters in the input can start other commands.", "Use subprocess.run([\"program\", argument]) without shell=True."),
    Rule("security", "High", JS, "code", r"\b(child_process\.)?exec(Sync)?\([^)]*(\+|\$\{)", "Command injection", "Input is glued into a shell command.", "Use execFile(\"program\", [argument])."),
    Rule("security", "High", ("Java",), "code", r"Runtime\.getRuntime\(\)\.exec\(", "Runs a system command", "Input that reaches this command can start other programs.", "Use ProcessBuilder with a fixed program and separate arguments."),
    Rule("security", "High", JS, "code", r"\.(innerHTML|outerHTML)\s*\+?=|document\.write\(|dangerouslySetInnerHTML", "Cross-site scripting (XSS)", "Text from a user would be treated as part of the page, including scripts.", "Use textContent for plain text.", (r"\.innerHTML(\s*=)", r".textContent\1")),
    Rule("security", "High", ("PHP",), "text", r"\becho\b.{0,80}\$_(GET|POST|REQUEST|COOKIE)", "Cross-site scripting (XSS)", "Text from a user is put in the page as it is, including scripts.", "Wrap it in htmlspecialchars().",
         (r"(\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]+\])(?!\s*,\s*ENT)", r"htmlspecialchars(\1, ENT_QUOTES)")),
    Rule("security", "High", ("Python",), "code", r"\b(c?[pP]ickle|marshal|dill)\.loads?\(", "Unsafe unpacking", "A prepared file can run code the moment it is loaded.", "Use json for data you did not create yourself."),
    Rule("security", "High", ("Python",), "code", r"\byaml\.load\((?!.*SafeLoader)", "Unsafe YAML loading", "A prepared file can run code while it is read.", "Use yaml.safe_load.", (r"\byaml\.load\(([^,()]*)(,[^()]*)?\)", r"yaml.safe_load(\1)")),
    Rule("security", "High", ("PHP",), "code", r"\bunserialize\(", "Unsafe unpacking", "A prepared value can run code.", "Use json_decode."),
    Rule("security", "High", ("Python",), "text", r"(?i)" + SECRET, "Password or key written in the code", "Everyone who sees this file has the secret.", "Keep it in an environment variable, and replace the secret if the file was ever shared.",
         (r"(?i)" + SECRET, _env('os.environ["{}"]')), "import os"),
    Rule("security", "High", ("JavaScript", "TypeScript"), "text", r"(?i)" + SECRET, "Password or key written in the code", "Everyone who sees this file has the secret.", "Keep it in an environment variable, and replace the secret if the file was ever shared.",
         (r"(?i)" + SECRET, _env("process.env.{}"))),
    Rule("security", "High", ("Java", "C", "C++", "C#", "PHP", "Bash", "Go", "Ruby", "Rust"), "text", r"(?i)" + SECRET, "Password or key written in the code", "Everyone who sees this file has the secret.", "Keep it in an environment variable, and replace the secret if the file was ever shared."),
    Rule("security", "High", ANY, "text", r"\bAKIA[0-9A-Z]{16}\b|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|\bghp_\w{36}\b|\bsk_live_\w{16,}", "Real-looking secret key", "This looks like a working key for an account or server.", "Cancel this key where it was made, create a new one, and keep it out of the code."),
    Rule("security", "High", C, "code", r"(?<!\w)gets\(", "gets can overflow memory", "It never checks how long the input is, so attackers can take over the program.", "Use fgets with a size.", (r"(?<!\w)gets\(\s*(\w+)\s*\)", r"fgets(\1, sizeof(\1), stdin)")),
    Rule("security", "High", C, "code", r"(?<!\w)(strcpy|strcat|sprintf)\(", "Copy without a length check", "Long text overflows into other memory.", "Use snprintf with the size of the target.", (r"(?<!\w)strcpy\(\s*(\w+)\s*,\s*([^;]+)\);", r'snprintf(\1, sizeof(\1), "%s", \2);')),
    Rule("security", "High", C, "text", r"scanf\(\s*\"[^\"]*%s", "scanf without a length limit", "Long input overflows into other memory.", "Put a limit in the format, such as %99s for a 100-letter buffer."),
    Rule("security", "High", C, "code", r"(?<!\w)printf\(\s*\w+\s*\)", "Text used as a format", "Input such as %n can read or change memory.", "Print it with \"%s\".", (r"(?<!\w)printf\(\s*(\w+)\s*\)", r'printf("%s", \1)')),
    Rule("security", "Medium", ("Python",), "code", r"\bverify\s*=\s*False", "Certificate check turned off", "Someone on the network can read or change the traffic.", "Leave verify on.", (r"\bverify\s*=\s*False", "verify=True")),
    Rule("security", "Medium", JS, "code", r"rejectUnauthorized\s*:\s*false", "Certificate check turned off", "Someone on the network can read or change the traffic.", "Leave the check on.", (r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true")),
    Rule("security", "Medium", ("Python",), "code", r"\bhashlib\.(md5|sha1)\(", "Weak hash", "MD5 and SHA-1 can be forged, and are quick to guess for passwords.", "Use sha256 for files, and hashlib.scrypt for passwords.", (r"\bhashlib\.(md5|sha1)\(", "hashlib.sha256(")),
    Rule("security", "Medium", ("PHP",), "code", r"(?<!\w)(md5|sha1)\(", "Weak hash", "MD5 and SHA-1 are quick to guess for passwords.", "Use password_hash() for passwords."),
    Rule("security", "Medium", ("Python",), "code", r"\bdebug\s*=\s*True", "Debug mode left on", "Error pages show your code, and can let visitors run commands.", "Turn it off before others can reach the app.", (r"\bdebug\s*=\s*True", "debug=False")),
    Rule("security", "Medium", ("Python",), "code", r"\b(token|password|secret|otp|code)\w*\s*=.{0,80}(?<!\.)\brandom\.", "Predictable random value", "The random module can be guessed.", "Use the secrets module."),
    Rule("security", "Medium", ("Bash",), "code", r"\bchmod\s+(-R\s+)?0?777\b", "Everyone can change this file", "Any user or program could replace it.", "Give only the owner write access.", (r"\bchmod(\s+-R)?\s+0?777\b", r"chmod\1 755")),
    Rule("security", "Low", ANY, "text", r"[\"']http://(?!localhost|127\.|0\.0\.0\.0|www\.w3\.org)", "Address without encryption", "Others on the network can read or change what is sent.", "Use https:// if the site supports it."),
    Rule("security", "Low", ("HTML",), "text", r"target=[\"']_blank[\"'](?!.*noopener)", "New tab keeps a link back", "Older browsers let the opened page change yours.", "Add rel=\"noopener\".", (r"(target=[\"']_blank[\"'])", r'\1 rel="noopener"')),

    # ---------- bugs: likely mistakes ----------
    Rule("bug", "Medium", ("Python",), "code", r"^\s*except\s*:", "Catches every error", "It also hides typing mistakes and stops Ctrl+C from working.", "Catch Exception, or better the exact error you expect.", (r"except\s*:", "except Exception:")),
    Rule("bug", "Low", ("Python",), "code", r"[=!]=\s*None\b", "Compare None with is", "== can be redefined by objects and give a wrong answer.", "Use is None.", (r"([=!])=\s*None\b", lambda m: "is None" if m[1] == "=" else "is not None")),
    Rule("bug", "Medium", ("Python",), "code", r"\bdef \w+\(.*=\s*(\[\s*\]|\{\s*\})", "Default list is shared between calls", "Python creates it once, so values from one call show up in the next.", "Use None as default and create the list inside."),
    Rule("bug", "High", ANY, "code", r"(?<![/*])/\s*0(?![\d.xXbB])(?!\s*/)\s*([;),]|$)", "Division by zero", "This always fails when it runs.", "Check the number before dividing."),
    Rule("bug", "Medium", ("JavaScript", "TypeScript", "Java", "C", "C++", "C#", "PHP"), "code", r"\b(if|while)\s*\(\s*\w+(\.\w+)*\s*=\s*[^=>]", "= used instead of ==", "This changes the value instead of comparing it.", "Use == (or === in JavaScript) to compare.",
         (r"(\b(?:if|while)\s*\(\s*\w+(?:\.\w+)*\s*)=(?![=>])", r"\1==")),
    Rule("bug", "Low", ("JavaScript",), "code", r"(?<![=!<>])[=!]=(?!=)", "Loose comparison", "== converts types first, so 0 == \"\" is true.", "Use === or !==.", (r"(?<![=!<>])([=!])=(?!=)", r"\1==")),
    Rule("bug", "Medium", ("Java",), "text", r"\w+\s*==\s*\"|\"\s*==\s*\w+", "Text compared with ==", "This checks whether it is the same object, not the same text.", "Use equals.", (r"(\w+)\s*==\s*(\"[^\"]*\")", r"\2.equals(\1)")),
    Rule("bug", "Medium", ("JavaScript", "TypeScript", "Java", "C", "C++", "C#"), "code", r"\b(if|for|while)\s*\([^;{}]*\)\s*;\s*$", "Stray ; after the condition", "The lines below run every time, or never repeat.", "Remove the ;"),
    Rule("bug", "High", ("SQL",), "code", r"(?i)^\s*(delete\s+from\s+\w+|update\s+\w+\s+set\s+[^;]+?)\s*;?\s*$", "Changes every row", "There is no WHERE, so the whole table is affected.", "Add a WHERE condition."),
]
