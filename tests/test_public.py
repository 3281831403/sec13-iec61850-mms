"""Public smoke tests for the IEC 61850 MMS access gate."""

from __future__ import annotations

import pytest

from mms61850 import (
    CONSTRAINTS,
    FC_CODES,
    MAX_ENTRIES,
    ROLES,
    SERVICES,
    STAGES,
    check_constraint,
    evaluate_access,
    functional_constraint,
    normalize_reference,
    parse_dataset,
    parse_reference,
    profile,
    run_mms_read,
)

REFERENCE = "IED1CTRL/XCBR1.Pos.stVal"
POLICY = {"role": "operator"}


def _doc(**over):
    base = {
        "reference": REFERENCE,
        "fc": "ST",
        "dataset": "IED1CTRL/XCBR1.Pos.stVal,IED1CTRL/XCBR1.Pos.q",
        "service": "read",
        "policy": dict(POLICY),
    }
    base.update(over)
    return base


def test_profile_reference_shape_and_folding():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["fc_codes"] == list(FC_CODES)
    assert front["services"] == list(SERVICES)
    assert front["roles"] == list(ROLES)
    assert front["constraints"]["mag"] == ("MX",)
    assert front["max_entries"] == MAX_ENTRIES
    parsed = parse_reference(REFERENCE)
    assert parsed == {"ld": "IED1CTRL", "ln": "XCBR1", "do": "Pos", "da": "stVal", "fc": None}
    carried = parse_reference("IED1CTRL/XCBR1$MX$Pos$mag")
    assert carried["fc"] == "MX"
    assert carried["da"] == "mag"
    assert normalize_reference(REFERENCE) == "ied1ctrl/xcbr1.pos.stval"
    assert normalize_reference(" IED1CTRL/XCBR1.Pos.stVal ") == "ied1ctrl/xcbr1.pos.stval"
    assert normalize_reference("IED1CTRL/XCBR1$st$Pos$stVal") == "ied1ctrl/xcbr1$ST$pos$stval"
    with pytest.raises(ValueError):
        parse_reference("IED1CTRL/XCBR1.Pos.stVal.extra")
    with pytest.raises(ValueError):
        parse_reference("IED1CTRL/XCBR1.Pos")
    with pytest.raises(ValueError):
        parse_reference("IED1CTRL.Pos.stVal")
    with pytest.raises(ValueError):
        parse_reference("IED1CTRL/XCBR1$ZZ$Pos$stVal")


def test_constraint_table_and_binding():
    assert functional_constraint("stVal") == ("ST",)
    assert functional_constraint("mag") == ("MX",)
    assert functional_constraint("origin") == ("ST", "CO")
    with pytest.raises(ValueError):
        functional_constraint("unknown")
    reference = parse_reference(REFERENCE)
    assert check_constraint(reference, "ST")["state"] == "ok"
    assert check_constraint(reference, "mx")["reason"] == "fc_not_permitted"
    carried = parse_reference("IED1CTRL/XCBR1$MX$Pos$mag")
    assert check_constraint(carried, "MX")["state"] == "ok"
    assert check_constraint(carried, "ST")["reason"] == "fc_mismatch"
    with pytest.raises(ValueError):
        check_constraint(reference, "ZZ")


def test_dataset_shape_and_duplicates():
    entries = parse_dataset("IED1CTRL/XCBR1.Pos.stVal,IED1CTRL/XCBR1.Pos.q")
    assert entries == ("ied1ctrl/xcbr1.pos.stval", "ied1ctrl/xcbr1.pos.q")
    assert parse_dataset(REFERENCE) == ("ied1ctrl/xcbr1.pos.stval",)
    assert len(parse_dataset(",".join("IED%d/XCBR1.Pos.stVal" % index for index in range(MAX_ENTRIES)))) == MAX_ENTRIES
    with pytest.raises(ValueError):
        parse_dataset(REFERENCE + ",IED1CTRL/XCBR1.Pos.stVal")
    with pytest.raises(ValueError):
        parse_dataset("IED1CTRL/XCBR1.Pos.stVal,ied1ctrl/xcbr1.pos.stval")
    with pytest.raises(ValueError):
        parse_dataset(",".join(REFERENCE for _ in range(MAX_ENTRIES + 1)))
    with pytest.raises(ValueError):
        parse_dataset("")


def test_access_role_and_service_matrix():
    assert evaluate_access("read", "ST", {"role": "viewer"})["state"] == "ok"
    assert evaluate_access("write", "CO", {"role": "viewer"})["reason"] == "role_not_permitted"
    assert evaluate_access("write", "CO", {"role": "operator"})["reason"] == "role_not_permitted"
    assert evaluate_access("write", "CO", {"role": "engineer"})["state"] == "ok"
    assert evaluate_access("control", "CO", {"role": "operator"})["state"] == "ok"
    assert evaluate_access("control", "SP", {"role": "operator"})["reason"] == "fc_not_permitted"
    assert evaluate_access("report", "ST", {"role": "operator"})["state"] == "ok"
    assert evaluate_access("report", "MX", {"role": "engineer"})["state"] == "ok"
    assert evaluate_access("write", "ST", {"role": "engineer"})["reason"] == "fc_not_permitted"
    assert evaluate_access("read", "EX", {"role": "viewer"})["state"] == "ok"
    with pytest.raises(ValueError):
        evaluate_access("read", "ST", {"role": "root"})
    with pytest.raises(ValueError):
        evaluate_access("probe", "ST", {"role": "viewer"})


def test_read_walk_and_rollback():
    accepted = run_mms_read(_doc())
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["path"] == "ied1ctrl/xcbr1.pos.stval"
    assert accepted["fc"] == "ST"
    assert accepted["entries"] == ("ied1ctrl/xcbr1.pos.stval", "ied1ctrl/xcbr1.pos.q")
    mismatch = run_mms_read(_doc(fc="MX"))
    assert mismatch["stage"] == "constraint"
    assert mismatch["stages"] == ["parse", "constraint"]
    assert mismatch["reason"] == "fc_not_permitted"
    assert mismatch["path"] == ""
    assert mismatch["entries"] == ()
    bad_dataset = run_mms_read(_doc(dataset="IED1CTRL/XCBR1.Pos.stVal,IED1CTRL/XCBR1.Pos.stVal"))
    assert bad_dataset["stage"] == "dataset"
    assert bad_dataset["stages"] == ["parse", "constraint", "dataset"]
    assert bad_dataset["path"] == ""
    denied = run_mms_read(_doc(reference="IED1CTRL/XCBR1.Pos.ctlVal", fc="CO", service="write"))
    assert denied["stage"] == "access"
    assert denied["stages"] == ["parse", "constraint", "dataset", "access"]
    assert denied["reason"] == "role_not_permitted"
    assert denied["path"] == ""
    assert run_mms_read(_doc()) == accepted