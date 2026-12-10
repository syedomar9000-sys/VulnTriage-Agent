"""Static rules and remediation guidance for Python security findings."""

import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    title: str
    severity: str
    cwe: str
    description: str
    remediation: str


CODE = Rule(
    "Code Injection", "High", "CWE-95",
    "Evaluating or executing untrusted data as Python can execute arbitrary code.",
    "Use a parser for structured data or an explicit allowlist of supported operations.",
)
COMMAND = Rule(
    "Command Injection", "High", "CWE-78",
    "A shell can interpret untrusted values as commands or shell syntax.",
    "Pass an argument list to subprocess with the shell disabled and allowlist the executable.",
)
DESERIALIZATION = Rule(
    "Unsafe Deserialization", "High", "CWE-502",
    "Loading untrusted serialized objects can invoke unintended behavior.",
    "Use a data-only format or an appropriate safe loader. Review how the input is trusted.",
)
WEAK_HASH = Rule(
    "Weak Hashing", "Low", "CWE-328",
    "MD5 and SHA-1 are unsuitable for security-sensitive integrity checks.",
    "Use SHA-256 for integrity or a dedicated password hashing function for credentials.",
)
SQL = Rule(
    "Potential SQL Injection", "Medium", "CWE-89",
    "Dynamically assembled SQL may treat input as query syntax.",
    "Pass values separately using your database driver's parameter binding.",
)

CALL_RULES = {
    "eval": CODE, "builtins.eval": CODE, "exec": CODE, "builtins.exec": CODE,
    "os.system": COMMAND, "os.popen": COMMAND,
    **dict.fromkeys(("pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "yaml.unsafe_load"), DESERIALIZATION),
    **dict.fromkeys(("hashlib.md5", "hashlib.sha1"), WEAK_HASH),
}
SHELL_CALLS = {
    "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output",
}
SAFE_YAML_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}


def qualified_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def resolve_name(node: ast.AST | None, imports: dict[str, str]) -> str:
    name = qualified_name(node)
    base, separator, rest = name.partition(".")
    return imports.get(base, base) + separator + rest


def import_bindings(tree: ast.Module) -> dict[str, str]:
    bindings = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                bindings[alias.asname or root] = alias.name if alias.asname else root
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for alias in node.names:
                bindings[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return bindings


def rule_for_call(call: ast.Call, name: str, imports: dict[str, str]) -> Rule | None:
    if name in SHELL_CALLS:
        if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in call.keywords):
            return COMMAND
    if name == "yaml.load":
        loader = next((kw.value for kw in call.keywords if kw.arg == "Loader"), None)
        if loader is None and len(call.args) > 1:
            loader = call.args[1]
        return None if resolve_name(loader, imports) in SAFE_YAML_LOADERS else DESERIALIZATION
    if name == "hashlib.new" and call.args and isinstance(call.args[0], ast.Constant):
        if isinstance(call.args[0].value, str) and call.args[0].value.lower() in {"md5", "sha1"}:
            return WEAK_HASH
    if isinstance(call.func, ast.Attribute) and call.func.attr in {"execute", "executemany"} and call.args:
        query = call.args[0]
        if isinstance(query, ast.JoinedStr):
            return SQL
        if isinstance(query, ast.BinOp) and isinstance(query.op, (ast.Add, ast.Mod)):
            left = query.left
            if isinstance(left, ast.JoinedStr) or (isinstance(left, ast.Constant) and isinstance(left.value, str)):
                return SQL
        if isinstance(query, ast.Call) and isinstance(query.func, ast.Attribute) and query.func.attr == "format":
            if isinstance(query.func.value, ast.Constant) and isinstance(query.func.value.value, str):
                return SQL
    return CALL_RULES.get(name)
