"""Report contract validator: schema check + semantic rules. stdlib only.

Schema v2 field `needs_human`; `schema_version: 2` is required."""
import os

from core import run_record, safety

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "report.schema.json")


def validate(report, expected_name=None):
    """Return list of error strings (empty = valid)."""
    if isinstance(report, dict) and report.get("schema_version") != 2:
        return ["$.schema_version: unsupported report schema_version %s (this reader validates v2 only; no older-version reader exists)" % (safety.frag(report.get("schema_version")),)]
    errs = run_record.validate(report, run_record.load_schema(SCHEMA_PATH))
    if errs or not isinstance(report, dict):
        return errs
    if expected_name is not None and report["name"] != expected_name:
        errs.append("$.name: %s != expected %s" % (safety.frag(report["name"]), safety.frag(expected_name)))
    if report["status"] == "done":
        if report["left"]:
            errs.append("$.status: 'done' but left is non-empty")
        if report["tests"]["fail"] > 0:
            errs.append("$.status: 'done' but tests.fail > 0")
    return errs
