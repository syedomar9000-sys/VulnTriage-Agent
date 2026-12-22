"""Safe display and storage defaults for LLM scan reports."""
from copy import deepcopy
import re

_HIDDEN = "[hidden in report]"
_EMAIL = re.compile(r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b", re.I)
_PHONE = re.compile(r"(?<![\w.])(?:\+?\d[() .-]*){7,15}(?![\w.])")
_ADDRESS = re.compile(r"\b\d{1,6}\s+(?:[\w.-]+\s+){1,5}(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|boulevard|blvd|way)\b", re.I)
_LABELED = re.compile(r"\b(?:full[ _-]*name|customer[ _-]*name|name|street[ _-]*address|address|contact)\s*[:=]\s*[^\n;,]+", re.I)

# Never copy model prose into an LLM report: it can quote data from any
# input line, including unlabelled names that a pattern cannot recognize.
_CATEGORIES = (
    (("privacy", "sensitive", "password", "private", "secret", "personal", "disclosure", "plaintext", "cleartext", "credential"),
     "Possible privacy issue", "Review whether private data is exposed or retained unnecessarily."),
    (("divide", "division", "arithmetic", "formula", "calculation"),
     "Possible calculation issue", "Review the calculation and its edge cases."),
    (("exception", "error", "failure"),
     "Possible error-handling issue", "Check whether failures are handled and reported correctly."),
    (("permission", "access", "authoriz", "authenticat"),
     "Possible access-control issue", "Review the access checks at the cited location."),
    (("input", "validation", "index", "empty"),
     "Possible input-handling issue", "Review how unexpected or empty input is handled."),
    (("state", "shared", "mutable"),
     "Possible state-handling issue", "Review how state is shared and updated."),
)


def redact_report_label(value):
    if not isinstance(value, str):
        return value
    for pattern in (_EMAIL, _ADDRESS, _PHONE, _LABELED):
        value = pattern.sub(_HIDDEN, value)
    return value


def protect_llm_report(report):
    if report.get("privacy_protected"):
        return report
    result = deepcopy(report)
    if "project" in result:
        result["project"]["title"] = redact_report_label(result["project"].get("title", "Review"))
        result["project"]["description"] = redact_report_label(result["project"].get("description", ""))
    for bucket in ("findings", "manual_review"):
        for item in result.get(bucket, []):
            text = str(item.get("title", "")).lower()
            title, detail = next(((label, description) for terms, label, description in _CATEGORIES
                                  if any(term in text for term in terms)),
                                 ("Possible code issue", "Review the cited location in your local source."))
            item.update(title=title, explanation=detail, code=[], vulnerable_line=0)
            if "file" in item:
                item["file"] = redact_report_label(item["file"])
            for key in ("matched_code", "ai_review", "patch", "remediation", "sink", "taint_trace"):
                item.pop(key, None)
            if "triage" in item:
                item["triage"]["recommendation"] = detail
    coverage = result.get("review_coverage", {})
    for key in ("files_reviewed", "files_skipped"):
        if key in coverage:
            coverage[key] = [redact_report_label(name) for name in coverage[key]]
    policy = result.get("policy_review")
    if policy:
        for key in ("file", "function"):
            policy[key] = redact_report_label(policy.get(key, ""))
        for row in policy.get("rows", []):
            row["field"] = redact_report_label(row.get("field", ""))
    result["privacy_protected"] = True
    return result
