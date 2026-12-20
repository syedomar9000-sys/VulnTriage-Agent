"""Bounded local C# and C++ baselines. Matches are review leads."""
import re

_UNSUPPORTED = {
    "C#": re.compile(r'"""|\$@?"|@\$"'),
    "C++": re.compile(r'R"|\\\r?\n'),
}
_COMMON = r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*(?:"|\\?$)|'(?:\\.|[^'\\\n])*(?:'|\\?$)"""
_IGNORED = {
    "C#": re.compile(r'@"(?:[^"]|"")*(?:"|\Z)|' + _COMMON, re.M),
    "C++": re.compile(r'^[ \t]*\#[^\n]*|' + _COMMON, re.M),
}
_NON_NEWLINE = re.compile(r"[^\n]")

_RULES = {
    "C#": (
        re.compile(r"\.\s*(EnableSensitiveDataLogging)\s*\(\s*(?:true\s*)?\)"),
        "CWE-532", "Sensitive data logging enabled",
        "Sensitive data logging is explicitly enabled. Check whether this runs outside development.",
        "Keep sensitive data logging off outside a controlled development environment.",
    ),
    "C++": (
        re.compile(r"(?<![\w:])(std\s*::\s*strcpy)\s*\("),
        "CWE-120", "Copy without a destination size",
        "This call does not take a destination size. Review the buffer capacity and input length.",
        "Prefer a size-aware string abstraction and verify length handling before copying.",
    ),
}


def native_findings(language, filename, source):
    """Return None when the limited lexical baseline cannot check this file."""
    if _UNSUPPORTED[language].search(source):
        return None
    pattern, cwe, title, explanation, remediation = _RULES[language]
    masked = _IGNORED[language].sub(lambda match: _NON_NEWLINE.sub(" ", match[0]), source)
    lines = source.split("\n")
    findings = []
    cursor = 0
    line = 1
    for match in pattern.finditer(masked):
        index = match.start(1)
        line += masked.count("\n", cursor, index)
        cursor = index
        start = max(0, line - 4)
        sink = re.sub(r"\s+", "", match[1])
        findings.append({
            "severity": "medium", "rule": sink, "file": filename,
            "line": line, "column": index - masked.rfind("\n", 0, index) - 1,
            "cwe": cwe, "title": title, "sink": sink,
            "explanation": explanation, "remediation": remediation,
            "code": lines[start:line + 3], "vulnerable_line": line - start,
            "taint_trace": [], "patch_strategies": [],
        })
    return findings
