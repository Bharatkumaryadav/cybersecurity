"""Says in plain words what each line does, from the parsed code rather than from guesses."""
import re

from .languages import walk

KINDS = [  # first match on the node type wins
    ("package", r"^package_"), ("doctype", r"^doctype$"), ("import", r"import|include|using_directive|use_declaration"), ("comment", r"comment"),
    ("class", r"^(class|struct|interface|enum|trait|impl)(_\w+)?_?(definition|declaration|specifier|item)?$|type_alias|impl_item"),
    ("function", r"function_(definition|declaration|item)|method_(definition|declaration)|^method$|constructor_declaration|arrow_function"),
    ("elseif", r"elif_clause|else_if"), ("else", r"^else(_clause)?$"), ("if", r"^if(_\w+)?$"), ("for", r"^(c_style_)?for(each|_in|_range)?(_\w+)?$|enhanced_for"), ("while", r"^(do|while)(_\w+)?$"),
    ("switch", r"switch|match_(statement|expression)"), ("case", r"(case|arm|default)\w*"),
    ("return", r"^return"), ("try", r"^try"), ("catch", r"except_clause|catch_clause|^rescue"), ("finally", r"finally"), ("raise", r"^(raise|throw)"), ("with", r"^with_"),
    ("break", r"^break"), ("continue", r"^continue"), ("pass", r"^pass"), ("decorator", r"^(decorator|annotation|marker_annotation)$"),
    ("let", r"(variable|lexical|field|short_var|const|let|var)_declaration|^local_variable|^declaration$|^variable_assignment$"),
    ("assign", r"(^|_)assignment(_expression)?$"), ("update", r"update_expression"), ("call", r"^(call|call_expression|method_invocation|invocation_expression|function_call_expression|new_expression|object_creation_expression)$"),
    ("echo", r"^echo"), ("command", r"^(command|pipeline|redirected_statement)$"), ("rule", r"^rule_set$"), ("prop", r"^declaration$"), ("pair", r"^pair$"), ("tag", r"^(start_tag|self_closing_tag)$"), ("close", r"^end_tag$"),
]
KINDS = [(k, re.compile(p)) for k, p in KINDS]
WRAPPERS = re.compile(r"^(expression_statement|export_statement|decorated_definition|global_statement|program|module|translation_unit|block|statement_block|compound_statement|body|document|source_file|stylesheet|declaration_list|class_body)$")
KNOWN = {
    "print": "shows {a} on the screen", "console.log": "writes {a} to the console", "System.out.println": "shows {a} on the screen", "printf": "shows {a} on the screen", "fmt.Println": "shows {a} on the screen",
    "Console.WriteLine": "shows {a} on the screen", "puts": "shows {a} on the screen", "echo": "shows {a}", "input": "asks the person to type something ({a})", "open": "opens the file {a}", "len": "counts the items in {a}",
    "range": "makes the numbers {a}", "int": "turns {a} into a whole number", "float": "turns {a} into a decimal number", "str": "turns {a} into text", "fetch": "requests {a} from the web", "requests.get": "downloads {a} from the web",
    "requests.post": "sends data to {a}", "JSON.parse": "reads JSON text from {a}", "json.loads": "reads JSON text from {a}", "json.dumps": "turns {a} into JSON text", "os.system": "runs the system command {a}", "subprocess.run": "runs the program {a}",
    "eval": "runs the text {a} as code", "exec": "runs the text {a} as code", "document.getElementById": "finds the page element {a}", "document.querySelector": "finds the page element {a}", "setTimeout": "runs {a} after a delay", "scanf": "reads input into {a}", "sleep": "waits {a}", "time.sleep": "waits {a} seconds",
}
COMMANDS = {"sudo": "runs as administrator", "rm": "deletes files", "cp": "copies files", "mv": "moves files", "cd": "goes to a folder", "ls": "lists files", "mkdir": "creates a folder", "chmod": "changes who may use a file", "curl": "sends a web request",
            "wget": "downloads a file", "grep": "searches text", "cat": "shows a file", "echo": "shows text", "export": "sets an environment variable", "apt": "installs software", "git": "uses Git", "pip": "installs Python packages", "npm": "installs or runs JavaScript packages", "nc": "opens a raw network connection"}
TAGS = {"html": "the whole page", "head": "information about the page", "body": "the visible page", "title": "the tab title", "div": "a box that groups content", "p": "a paragraph", "a": "a link", "img": "a picture", "form": "a form", "input": "an input field", "button": "a button",
        "script": "JavaScript", "style": "CSS styling", "link": "a link to another file, such as CSS", "ul": "a bullet list", "li": "a list item", "table": "a table", "span": "a piece of text", "h1": "the main heading", "h2": "a heading", "h3": "a heading", "meta": "a page setting"}


def kind_of(node):
    return next((k for k, p in KINDS if p.search(node.type)), None)


def short(node, n=70) -> str:
    text = " ".join(node.text.decode(errors="replace").split()) if node is not None else ""
    return text if len(text) <= n else text[: n - 1] + "…"


def field(node, *names):
    return next((c for c in (node.child_by_field_name(n) for n in names) if c is not None), None)


def bare(node) -> str:
    text = short(node)
    return text[1:-1].strip() if text[:1] == "(" and text[-1:] == ")" else text


def describe_call(node) -> str:
    target, args = field(node, "function", "name", "constructor", "type", "method"), field(node, "arguments", "argument_list")
    owner = field(node, "object", "receiver")
    name = (short(owner) + "." if owner is not None else "") + short(target)
    given = bare(args)
    if name in KNOWN:
        return KNOWN[name].format(a=given or "nothing")
    if node.type.startswith(("new", "object_creation")):
        return f"creates a new {name}" + (f" from {given}" if given else "")
    return f"calls {name or short(node)}" + (f" with {given}" if given else "")


def describe_value(node) -> str:
    if node is None:
        return "nothing yet"
    if kind_of(node) != "call":
        return short(node)
    does = describe_call(node)
    return f"the result of {short(node)}" + ("" if does.startswith(("calls", "creates")) else f", which {does},")


def describe(node, kind) -> str | None:
    name, cond = short(field(node, "name")), field(node, "condition")
    if kind == "import":
        return f"Brings in code from elsewhere: {short(node)}"
    if kind == "comment":
        return "A note for people. The computer skips it."
    if kind == "class":
        return f"Defines {name or 'a type'}, a blueprint that groups data and actions."
    if kind == "function":
        params = bare(field(node, "parameters", "parameter"))
        name = name or short(field(field(node, "declarator"), "declarator")) if field(node, "declarator") is not None or name else name
        if not params and field(node, "declarator") is not None:
            params = bare(field(field(node, "declarator"), "parameters"))
        return f"Creates the function {name or '(no name)'}" + (f", which needs: {params}." if params and params != "void" else ", which needs no input.")
    if kind in ("if", "elseif", "while"):
        start = {"if": "Only continues inside if this is true", "elseif": "Otherwise, checks if this is true", "while": "Repeats as long as this is true"}[kind]
        return f"{start}: {bare(cond)}" if cond is not None else start + "."
    if kind == "for":
        left, right = field(node, "left", "name", "pattern"), field(node, "right", "value")
        return f"Repeats for each {short(left)} in {short(right)}." if left is not None and right is not None else "Repeats the lines inside, counting as it goes."
    if kind == "return":
        kids = node.named_children
        return f"Gives back {describe_value(kids[0])} and ends the function." if kids else "Ends the function."
    if kind == "let":
        d = next((c for c in walk(node) if c.type in ("variable_declarator", "init_declarator", "const_spec", "var_spec")), node)
        left, right = field(d, "name", "declarator", "left", "pattern"), field(d, "value", "right")
        if right is not None and kind_of(right) == "function":
            return describe(right, "function").replace("(no name)", short(left))
        if left is None and "variable_declaration" in node.type:
            return "Creates a variable."
        return f"Creates {short(left)}" + (f" and stores {describe_value(right)} in it." if right is not None else ", without a value yet.")
    if kind == "assign":
        left, right = field(node, "left"), field(node, "right")
        op = re.search(r"(\+|-|\*|/)=", short(node, 200)[len(short(left)):][:6])
        return f"Changes {short(left)} using {short(right)}." if op else f"Stores {describe_value(right)} in {short(left)}."
    if kind == "call":
        text = describe_call(node)
        return text[0].upper() + text[1:] + "."
    if kind == "command":
        cmd = next((c for c in walk(node) if c.type == "command_name"), None)
        first = short(cmd)
        return f"{first}: {COMMANDS.get(first, 'runs this program')}." + (" The output goes to the next program." if node.type == "pipeline" else "")
    if kind in ("tag", "close"):
        tag = short(next((c for c in node.children if c.type == "tag_name"), None)).lower()
        return f"Starts {TAGS.get(tag, 'a ' + tag + ' element')}." if kind == "tag" else f"Ends {tag}."
    if kind == "rule":
        return f"Styles everything that matches: {short(node.children[0])}"
    if kind == "pair":
        return f"Sets {short(field(node, 'key'))}."
    return {"package": "Names the package this file belongs to.", "doctype": "Says that this is an HTML page.", "else": "Runs when the check above was not true.", "switch": "Picks one of several options.", "case": "One of the options.", "try": "Tries the lines inside and watches for errors.",
            "catch": "Runs if something goes wrong above.", "finally": "Always runs at the end, with or without an error.", "raise": "Stops here with an error.", "with": "Opens something and closes it again by itself afterwards.",
            "break": "Leaves the loop.", "continue": "Skips to the next round of the loop.", "pass": "Does nothing. A placeholder.", "decorator": "Adds extra behaviour to what comes next.", "update": f"Changes {short(node).strip('+-')} by one.",
            "echo": f"Shows {short(node)[5:].rstrip(';')} on the page.", "prop": "A style setting."}.get(kind)


def explain(root, code, language) -> list[dict]:
    lines, said = code.splitlines(), {}
    if root is not None:
        for n in walk(root):
            row = n.start_point[0]
            if row in said or not n.is_named or n.is_error or WRAPPERS.match(n.type) or row >= len(lines):
                continue
            if lines[row][: n.start_point[1]].strip() and not re.match(r"^\s*(\}|export|default|async|public|private|protected|static|final|@\w+|\s)*\s*$", lines[row][: n.start_point[1]]):
                continue  # only what the line starts with
            kind = "prop" if language == "CSS" and n.type == "declaration" else kind_of(n)
            if language == "Python" and n.type == "string":
                said[row] = "A description for people. It does not do anything."
            elif text := kind and describe(n, kind):
                said[row] = text
    out = []
    for i, line in enumerate(lines):
        bare_line = line.strip()
        if not bare_line:
            continue
        text = said.get(i)
        if not text:
            text = ("Ends the block." if re.fullmatch(r"[\])};,\s]+|end|fi|done", bare_line) else "Belongs to the line above." if out else "Part of the code that follows.")
        out.append({"line": i + 1, "code": line[:300], "text": text})
    return out


PURPOSE = [
    (r"\b(flask|fastapi|django|express|http\.createServer|spring)\b", "a web server"), (r"\b(tensorflow|torch|sklearn|keras)\b", "machine learning"), (r"\b(pandas|numpy|matplotlib)\b", "data analysis"),
    (r"\b(pygame|unity)\b", "a game"), (r"\b(socket|scapy|nmap|paramiko)\b", "a network tool"), (r"\b(selenium|beautifulsoup|bs4|scrapy|puppeteer)\b", "a website reader (scraper)"), (r"\b(tkinter|PyQt\d?|javax\.swing)\b", "a desktop app"),
    (r"\b(react|vue|angular|document\.|addEventListener)\b", "web page behaviour"), (r"\b(sqlite3|mysql|psycopg2|pymongo|mongoose|jdbc|mysqli)\b", "working with a database"), (r"\b(requests|axios|fetch|urllib)\b", "talking to websites or APIs"),
]


def about(root, code) -> dict:
    kinds = [kind_of(n) for n in walk(root) if n.is_named] if root is not None else []
    return {"functions": kinds.count("function"), "classes": kinds.count("class"), "lines": len([x for x in code.splitlines() if x.strip()]),
            "purpose": [text for p, text in PURPOSE if re.search(p, code, re.I)][:2]}
