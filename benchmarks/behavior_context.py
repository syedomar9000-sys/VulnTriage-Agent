"""Compare behavior-aware quality prompts using only fixed fictional snippets."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from benchmarks.evidence_verifier import config
from llm_scan import GroqDemoModel, GroqScanError, build_llm_report

DRAFT = (
    " Compare the actual behavior with any explicit contract or examples in the source. "
    "Prioritize demonstrated contradictions over speculative missing validation. "
    "Do not invent requirements or flag a documented input assumption by itself."
)

CASES = (
    ("discount-no-contract", 'def discount(total, percent):\n    return total * (1 - percent)\n', None),
    ("discount-wrong", 'def discount(total, percent):\n    """Percent is 0 to 100: discount(100, 20) returns 80."""\n    return total * (1 - percent)\n', 3),
    ("discount-right", 'def discount(total, percent):\n    """Percent is 0 to 100: discount(100, 20) returns 80."""\n    return total * (1 - percent / 100)\n', None),
    ("order-wrong", 'def unique(values):\n    """Return distinct values in first-seen order; [3, 1, 3] becomes [3, 1]."""\n    return sorted(set(values))\n', 3),
    ("order-right", 'def unique(values):\n    """Return distinct values in first-seen order; [3, 1, 3] becomes [3, 1]."""\n    return list(dict.fromkeys(values))\n', None),
    ("median-wrong", 'def median(values):\n    """Given a sorted list, average the middle two elements when its length is even."""\n    n = len(values)\n    if n == 0:\n        return None\n    mid = n // 2\n    if n % 2:\n        return values[mid]\n    return (values[mid] + values[mid + 1]) / 2\n', 9),
)


def main():
    model = GroqDemoModel(config())
    for name, source, expected_line in CASES:
        with TemporaryDirectory(prefix="vt-behavior-eval-") as directory:
            root = Path(directory).resolve()
            source_path = root / "example.py"
            source_path.write_text(source)
            variants = ("current",) if name == "discount-no-contract" else ("current", "draft")
            for variant in variants:
                def decide(messages):
                    if variant == "draft":
                        messages = [dict(messages[0], content=messages[0]["content"] + DRAFT), *messages[1:]]
                    return model(messages)

                row = {"case": name, "variant": variant, "expected_line": expected_line}
                try:
                    report = build_llm_report(root, [source_path], model.config.model,
                                              model_factory=lambda _: decide, focus="quality")
                    row["findings"] = [{k: f[k] for k in ("title", "line", "explanation")} for f in report["findings"]]
                except GroqScanError as error:
                    row.update(http=error.status, retry_after=error.retry_after)
                except (ValueError, OSError, KeyError, TypeError) as error:
                    row["error"] = type(error).__name__
                print(json.dumps(row), flush=True)
                if row.get("http") == 429:
                    return


if __name__ == "__main__":
    main()
