"""Compare explicit recipient permissions with literal Python report fields."""
import ast
from pathlib import Path
from typing import Annotated
from pydantic import BaseModel, ConfigDict, Field

from repository_review import _read_lines

Label = Annotated[str, Field(min_length=1, max_length=100)]


class ReportPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    file: Annotated[str, Field(min_length=1, max_length=400)]
    function: Label
    recipient: Label
    fields: Annotated[dict[Label, Annotated[list[Label], Field(max_length=30)]], Field(max_length=40)]


def audit_report_policy(root, candidates, policy):
    location = Path(policy.file)
    base = {"file": policy.file, "function": policy.function, "rows": []}
    path = root / location
    if (location.is_absolute() or ".." in location.parts or path.suffix != ".py"
            or path not in candidates):
        return {**base, "status": "unavailable"}
    try:
        tree = ast.parse("\n".join(_read_lines(root, path)))
    except (OSError, ValueError, SyntaxError, RuntimeError):
        return {**base, "status": "unavailable"}
    functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and node.name == policy.function]
    if len(functions) != 1:
        return {**base, "status": "not_established"}
    # Deliberately support only a single direct literal return; dynamic fields
    # and multiple possible return paths are outside this check's scope.
    body = functions[0].body
    node = body[-1] if body else None
    returns = [n for n in ast.walk(functions[0]) if isinstance(n, ast.Return)]
    if len(returns) != 1 or not isinstance(node, ast.Return) or not isinstance(node.value, ast.Dict):
        return {**base, "status": "not_established"}
    keys = node.value.keys
    if len(keys) > 40 or any(not isinstance(key, ast.Constant) or not isinstance(key.value, str)
                              or len(key.value) > 100 for key in keys):
        return {**base, "status": "not_established"}
    rows = []
    for key in keys:
        recipients = policy.fields.get(key.value)
        decision = ("unknown" if recipients is None else
                    "allowed" if policy.recipient in recipients else "not_allowed")
        rows.append({"field": key.value, "line": key.lineno, "decision": decision})
    return {**base, "status": "checked", "rows": rows}
