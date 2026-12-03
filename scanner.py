"""AI security scanner for Python files.
Pipeline: (1) an AST pass finds candidate vulnerabilities with exact line numbers (grounded evidence);
(2) an LLM reviews each candidate in context, confirms or rejects it, and writes the severity + fix.
Provider: local Ollama by default (no API key). The guide uses Gemini; swap ask_llm() to change providers.
Usage: python scanner.py <file-or-dir> [--json] [--no-llm]"""
import ast, json, os, pathlib, re, sys

MODEL = os.environ.get("SCANNER_MODEL", "qwen2.5:1.5b")
COLORS = {"CRITICAL": "\033[1;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[1;33m", "LOW": "\033[1;36m"}
RESET = "\033[0m"
ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SECRET_NAME = re.compile(r"(key|secret|token|passw)", re.I)


def _name(node):
    if isinstance(node, ast.Attribute): return f"{_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Name): return node.id
    return ""


def _dynamic_str(node):
    return isinstance(node, (ast.BinOp, ast.JoinedStr)) or (isinstance(node, ast.Call) and _name(node.func).endswith("format"))


def candidates(code):
    out = []
    for n in ast.walk(ast.parse(code)):
        if isinstance(n, ast.Call):
            f = _name(n.func)
            if f.endswith(("execute", "executemany")) and n.args and _dynamic_str(n.args[0]):
                out.append((n.lineno, "SQL injection", "HIGH", "query built by string concatenation/f-string"))
            if f in ("hashlib.md5", "hashlib.sha1"):
                out.append((n.lineno, "Weak hashing", "HIGH", f"{f} used (unsuitable for passwords)"))
            if f in ("os.system", "os.popen") or (f.startswith("subprocess.") and any(k.arg == "shell" and getattr(k.value, "value", False) is True for k in n.keywords)):
                out.append((n.lineno, "Command injection", "CRITICAL", f"{f} with a shell"))
            if f in ("eval", "exec"):
                out.append((n.lineno, "Code injection", "CRITICAL", f"{f}() call"))
            if f in ("pickle.load", "pickle.loads") or (f == "yaml.load" and not any(k.arg == "Loader" for k in n.keywords)):
                out.append((n.lineno, "Insecure deserialization", "HIGH", f"{f} on possibly untrusted data"))
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and len(n.value.value) >= 8:
            for t in n.targets:
                if isinstance(t, ast.Name) and SECRET_NAME.search(t.id):
                    out.append((n.lineno, "Hard-coded secret", "MEDIUM", f"{t.id} assigned a string literal"))
    return sorted(out)


def ask_llm(snippet, kind, why):
    import ollama
    prompt = (f"You are an application security expert. A static check flagged this Python code as possible {kind} ({why}).\n"
              f"```python\n{snippet}\n```\nIs it a real vulnerability? Reply ONLY with JSON: "
              '{"real": true|false, "severity": "CRITICAL|HIGH|MEDIUM|LOW", "fix": "<one concrete sentence>"}')
    r = ollama.chat(model=MODEL, format="json", options={"temperature": 0}, messages=[{"role": "user", "content": prompt}])
    try:
        return json.loads(r["message"]["content"])
    except json.JSONDecodeError:
        return {}


def scan_file(path, use_llm=True):
    code = pathlib.Path(path).read_text()
    lines = code.splitlines()
    found = []
    for line, kind, sev, why in candidates(code):
        snippet = "\n".join(lines[max(0, line - 3):line + 1])
        v = ask_llm(snippet, kind, why) if use_llm else {}
        llm_sev = str(v.get("severity", "")).upper()
        found.append({"file": str(path), "line": line, "type": kind, "evidence": why,
                      "severity": llm_sev if llm_sev in ORDER else sev,
                      "llm_confirmed": v.get("real") if v else None, "fix": v.get("fix") or "see evidence"})
    return sorted(found, key=lambda f: (ORDER.index(f["severity"]), f["line"]))


def main(argv):
    target = pathlib.Path(argv[1])
    files = sorted(target.rglob("*.py")) if target.is_dir() else [target]
    allf = [f for p in files for f in scan_file(p, "--no-llm" not in argv)]
    if "--json" in argv:
        print(json.dumps(allf, indent=2)); return
    color = sys.stdout.isatty() or os.environ.get("FORCE_COLOR")
    for f in allf:
        tag = f"[{f['severity']}]"
        print(f"{COLORS[f['severity']] if color else ''}{tag:<10}{RESET if color else ''} {f['file']}:{f['line']}  {f['type']} ({f['evidence']})\n           fix: {f['fix']}")
    print(f"\n{len(allf)} finding(s) in {len(files)} file(s)")


if __name__ == "__main__":
    main(sys.argv)
