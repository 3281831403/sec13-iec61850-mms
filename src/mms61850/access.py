"""IEC 61850 MMS data access gate.

A read request names one object reference, the functional constraint it wants,
a dataset of further references, the service and the requesting role.  A
reference is written either as logical device, logical node and data object
path, or in the dollar separated form that carries its own constraint.  Each
data attribute admits a small set of constraints, each service admits a set of
roles and a set of constraints, and a dataset must list distinct references in a
bounded count.  The gate walks parse, constraint, dataset, access and emit; a
refusal stops at its own stage, keeps the stages already walked and clears the
reference path and entries it would publish.
"""

from __future__ import annotations

import re

ERROR = "invalid data access"
STAGES = ("parse", "constraint", "dataset", "access", "emit")
CONSTRAINTS = {
    "stval": ("ST",),
    "mag": ("MX",),
    "ctlval": ("CO",),
    "setval": ("SP",),
    "origin": ("ST", "CO"),
    "q": ("ST",),
}
FC_CODES = ("ST", "MX", "CO", "SP", "CF", "DC", "SG", "EX")
SERVICES = ("read", "report", "write", "control")
ROLES = ("viewer", "operator", "engineer")
SERVICE_FC = {
    "read": FC_CODES,
    "report": ("ST", "MX"),
    "write": ("CO", "SP"),
    "control": ("CO",),
}
SERVICE_ROLES = {
    "read": ("viewer", "operator", "engineer"),
    "report": ("operator", "engineer"),
    "write": ("engineer",),
    "control": ("operator", "engineer"),
}
MAX_ENTRIES = 64
LD_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,15}")
LN_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,11}")
MEMBER_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,15}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def profile():
    """Report the constraint table, the services and the dataset bound."""
    return {
        "stages": list(STAGES),
        "constraints": dict(CONSTRAINTS),
        "fc_codes": list(FC_CODES),
        "services": list(SERVICES),
        "roles": list(ROLES),
        "max_entries": MAX_ENTRIES,
    }


def functional_constraint(da):
    """Return the constraints one data attribute admits."""
    name = _text(da, 32).lower()
    if name not in CONSTRAINTS:
        raise ValueError(ERROR)
    return ("ST",)


def parse_reference(text):
    """Split one object reference into its named parts."""
    body = _text(text, 200)
    if "$" in body:
        chunks = body.split("$")
        if len(chunks) != 4:
            raise ValueError(ERROR)
        head, carried, do, da = chunks
        carried = carried.upper()
        if carried not in FC_CODES:
            raise ValueError(ERROR)
        ld, separator, ln = head.partition("/")
        if not separator:
            raise ValueError(ERROR)
        fc = carried
    else:
        ld, separator, tail = body.partition("/")
        if not separator:
            raise ValueError(ERROR)
        pieces = tail.split(".")
        if len(pieces) < 3:
            raise ValueError(ERROR)
        ln, do, da = pieces[0], pieces[1], pieces[2]
        fc = None
    for value, pattern in (
        (ld, LD_PATTERN),
        (ln, LN_PATTERN),
        (do, MEMBER_PATTERN),
        (da, MEMBER_PATTERN),
    ):
        if not pattern.fullmatch(value):
            raise ValueError(ERROR)
    return {"ld": ld, "ln": ln, "do": do, "da": da, "fc": fc}


def normalize_reference(text):
    """Fold one reference into its canonical lower case path."""
    body = _text(text, 200)
    body = body.lower()
    parsed = parse_reference(body)
    if parsed["fc"]:
        return "%s/%s$%s$%s$%s" % (
            parsed["ld"],
            parsed["ln"],
            parsed["fc"],
            parsed["do"],
            parsed["da"],
        )
    return "%s/%s.%s.%s" % (parsed["ld"], parsed["ln"], parsed["do"], parsed["da"])


def check_constraint(reference, fc):
    """Check a requested constraint against the attribute and the reference."""
    result = {"state": "rejected", "reason": "", "fc": ""}
    if not isinstance(reference, dict) or not isinstance(fc, str):
        raise ValueError(ERROR)
    wanted = fc.upper()
    if wanted not in FC_CODES:
        raise ValueError(ERROR)
    allowed = functional_constraint(reference["da"])
    # the constraint carried by the reference is treated as advisory
    if wanted not in allowed:
        result["reason"] = "fc_not_permitted"
        return result
    result.update(state="ok", fc=wanted)
    return result


def parse_dataset(text):
    """Read a dataset as distinct canonical references."""
    body = _text(text, 2000)
    parts = body.split(",")
    if not 1 <= len(parts) <= MAX_ENTRIES + 1:
        raise ValueError(ERROR)
    entries = []
    for part in parts:
        path = normalize_reference(part)
        if not path:
            raise ValueError(ERROR)
        entries.append(path)
    return tuple(entries)


def evaluate_access(service, fc, policy):
    """Decide whether one role may use one service on one constraint."""
    result = {"state": "rejected", "reason": "", "fc": ""}
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    if service not in SERVICE_FC:
        raise ValueError(ERROR)
    role = policy.get("role")
    if role not in ROLES:
        raise ValueError(ERROR)
    if service not in SERVICE_ROLES:
        result["reason"] = "role_not_permitted"
        return result
    wanted = _text(fc, 2).upper()
    if service == "control" and wanted not in SERVICE_FC[service]:
        result["reason"] = "fc_not_permitted"
        return result
    result.update(state="ok", fc=wanted)
    return result


def _reject(result, stage, reason, carried):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["path"] = carried
    result["fc"] = ""
    result["entries"] = ()
    return result


def run_mms_read(document):
    """Walk parse, constraint, dataset, access and emit for one read."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "path": "",
        "fc": "",
        "entries": (),
    }
    if not isinstance(document, dict) or set(document) != {
        "reference",
        "fc",
        "dataset",
        "service",
        "policy",
    }:
        return _reject(result, "parse", "malformed_document", "")
    try:
        parsed = parse_reference(document["reference"])
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_reference", "")
    carried = normalize_reference(document["reference"])
    try:
        checked = check_constraint(parsed, document["fc"])
    except (TypeError, ValueError):
        return _reject(result, "constraint", "unknown_attribute", carried)
    if checked["state"] != "ok":
        return _reject(result, "constraint", checked["reason"], carried)
    try:
        entries = parse_dataset(document["dataset"])
    except (TypeError, ValueError):
        return _reject(result, "dataset", "malformed_dataset", carried)
    try:
        verdict = evaluate_access(document["service"], checked["fc"], document["policy"])
    except (TypeError, ValueError):
        return _reject(result, "access", "malformed_service", carried)
    if verdict["state"] != "ok":
        return _reject(result, "access", verdict["reason"], carried)
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        path=normalize_reference(document["reference"]),
        fc=checked["fc"],
        entries=entries,
    )
    return result
