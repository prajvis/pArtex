#!/usr/bin/env python3
"""Minimal append-only hypothesis/evidence/verdict case ledger."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
TYPES = {"hypothesis", "evidence", "verdict"}
REQUIRED_ROLES = ("observation", "reproduction", "impact")
ROLE_LABELS = {"observation": "observation", "reproduction": "reproduction", "impact": "impact", "refutation": "refutation"}
ROLES = set(ROLE_LABELS)
EFFECTS = {"supports", "refutes", "context"}
STATUSES = {"confirmed", "killed", "inconclusive", "deferred", "provisional"}
STATUS_LABELS = {"active": "active", "confirmed": "confirmed", "killed": "killed",
                 "inconclusive": "inconclusive", "deferred": "deferred", "provisional": "provisionally confirmed"}
ORIGINS = {"model", "skill", "skill-modified"}
LIMITS = {"claim": 240, "scope": 160, "summary": 240, "reason": 500, "disprove_if": 240,
          "deviates_from": 160, "deviation_note": 500}
BOARD_LIMIT = 8000
ID_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")


class LedgerError(Exception):
    pass


class ReportWriteError(OSError):
    pass


def paths(case_arg):
    case = Path(case_arg).expanduser().resolve()
    return case, case / "ledger.jsonl", case / "evidence-validation.md"


def ensure_case(case):
    case.mkdir(parents=True, exist_ok=True)
    (case / "artifacts").mkdir(exist_ok=True)
    (case / "ledger.jsonl").touch(exist_ok=True)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_short_text(value, field):
    value = " ".join(str(value).split())
    if not value:
        raise LedgerError(f"{field} must not be empty")
    if len(value) > LIMITS[field]:
        raise LedgerError(f"{field} exceeds {LIMITS[field]} characters")
    return value


def check_id(value, prefix):
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise LedgerError(f"invalid id: {value}")
    if not value.startswith(prefix):
        raise LedgerError(f"{value} must start with {prefix}")


def resolve_artifact(case, relative):
    candidate = Path(relative)
    if candidate.is_absolute():
        raise LedgerError("artifact path must be relative to the case directory")
    root, resolved = case.resolve(), (case / candidate).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise LedgerError("artifact path escapes the case directory") from exc
    if not resolved.is_file():
        raise LedgerError(f"artifact does not exist: {relative}")
    return resolved


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def read_records(ledger):
    if not ledger.exists():
        return []
    try:
        text = ledger.read_bytes().decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise LedgerError(f"ledger is not valid UTF-8 at byte {exc.start}") from exc
    records = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            raise LedgerError(f"line {number}: blank lines are not allowed")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LedgerError(f"line {number}: invalid JSON: {exc.msg}") from exc
        if not isinstance(record, dict):
            raise LedgerError(f"line {number}: record must be a JSON object")
        records.append(record)
    return records


def validate(case, records):
    all_ids, hypotheses, evidence = {}, {}, {}
    prefixes = {"hypothesis": "H", "evidence": "E", "verdict": "V"}
    for line, record in enumerate(records, 1):
        kind, record_id = record.get("type"), record.get("id")
        if record.get("v") != SCHEMA_VERSION:
            raise LedgerError(f"line {line}: v must be {SCHEMA_VERSION}")
        if kind not in TYPES:
            raise LedgerError(f"line {line}: unknown record type {kind!r}")
        check_id(record_id, prefixes[kind])
        if record_id in all_ids:
            raise LedgerError(f"line {line}: duplicate id {record_id}")
        all_ids[record_id] = record

        # Optional lens-not-boundary fields (absent = legacy record, still valid)
        origin = record.get("origin")
        if origin is not None and origin not in ORIGINS:
            raise LedgerError(f"line {line}: invalid origin {origin!r}")
        deviates_from = record.get("deviates_from")
        if deviates_from is not None:
            if not isinstance(deviates_from, str):
                raise LedgerError(f"line {line}: deviates_from must be a string")
            validate_short_text(deviates_from, "deviates_from")
        deviation_note = record.get("deviation_note")
        if deviation_note is not None:
            if deviates_from is None:
                raise LedgerError(f"line {line}: deviation_note requires deviates_from")
            if not isinstance(deviation_note, str):
                raise LedgerError(f"line {line}: deviation_note must be a string")
            validate_short_text(deviation_note, "deviation_note")

        if kind == "hypothesis":
            validate_short_text(record.get("claim", ""), "claim")
            validate_short_text(record.get("scope", ""), "scope")
            conditions = record.get("disprove_if")
            if not isinstance(conditions, list) or not conditions:
                raise LedgerError(f"line {line}: disprove_if must be a non-empty list")
            for condition in conditions:
                if not isinstance(condition, str):
                    raise LedgerError(f"line {line}: disprove_if entries must be strings")
                validate_short_text(condition, "disprove_if")
            hypotheses[record_id] = record
            continue

        hypothesis = record.get("hypothesis")
        if hypothesis not in hypotheses:
            raise LedgerError(f"line {line}: missing prior hypothesis {hypothesis}")
        if kind == "evidence":
            if record.get("role") not in ROLES:
                raise LedgerError(f"line {line}: invalid evidence role")
            if record.get("effect") not in EFFECTS:
                raise LedgerError(f"line {line}: invalid evidence effect")
            validate_short_text(record.get("summary", ""), "summary")
            relative = record.get("artifact")
            if not isinstance(relative, str):
                raise LedgerError(f"line {line}: artifact must be a string")
            if record.get("sha256") != digest(resolve_artifact(case, relative)):
                raise LedgerError(f"line {line}: {record_id} artifact SHA-256 mismatch")
            evidence[record_id] = record
            continue

        status, refs = record.get("status"), record.get("evidence")
        if status not in STATUSES:
            raise LedgerError(f"line {line}: invalid verdict status")
        if not isinstance(refs, list) or not refs:
            raise LedgerError(f"line {line}: verdict must reference evidence")
        selected = []
        for evidence_id in refs:
            if evidence_id not in evidence:
                raise LedgerError(f"line {line}: missing prior evidence {evidence_id}")
            item = evidence[evidence_id]
            if item["hypothesis"] != hypothesis:
                raise LedgerError(f"line {line}: evidence {evidence_id} belongs to another hypothesis")
            selected.append(item)
        validate_short_text(record.get("reason", ""), "reason")
        if status == "confirmed":
            missing = set(REQUIRED_ROLES) - {item["role"] for item in selected}
            if missing:
                raise LedgerError(f"line {line}: confirmed verdict missing roles: {', '.join(sorted(missing))}")
        if status == "provisional":
            missing = {"observation", "reproduction"} - {item["role"] for item in selected}
            if missing:
                raise LedgerError(f"line {line}: provisional verdict missing roles: {', '.join(sorted(missing))}")
        if status == "killed" and not any(
            item["role"] == "refutation" or item["effect"] == "refutes" for item in selected
        ):
            raise LedgerError(f"line {line}: killed verdict requires role=refutation or effect=refutes evidence")
    return all_ids


def verified(case):
    ledger = paths(case)[1]
    records = read_records(ledger)
    validate(case, records)
    return records


def derive_state(records):
    hypotheses = {r["id"]: r for r in records if r["type"] == "hypothesis"}
    evidence = {key: [] for key in hypotheses}
    verdicts = {}
    for record in records:
        if record["type"] == "evidence":
            evidence[record["hypothesis"]].append(record)
        elif record["type"] == "verdict":
            verdicts[record["hypothesis"]] = record
    return hypotheses, evidence, verdicts


def report_gate(records):
    hypotheses, evidence, verdicts = derive_state(records)
    gaps = []
    for hypothesis_id, item in hypotheses.items():
        verdict = verdicts.get(hypothesis_id)
        if verdict is None:
            continue
        if verdict["status"] == "provisional":
            gaps.append(f"{hypothesis_id} is still provisional, not closed")
        elif verdict["status"] == "confirmed":
            referenced = [e for e in evidence[hypothesis_id] if e["id"] in verdict["evidence"]]
            missing = set(REQUIRED_ROLES) - {e["role"] for e in referenced}
            if missing:
                gaps.append(f"{hypothesis_id} confirmed missing roles: {', '.join(sorted(missing))}")
    if gaps:
        raise LedgerError("REPORT gate failed: " + "; ".join(gaps))


def render_blackboard(records):
    hypotheses, evidence, verdicts = derive_state(records)

    def build(defer_collapse, evidence_cap):
        counts = {"deferred": 0, "evidence_collapsed": 0}
        groups = {"confirmed": [], "provisional": [], "active": [], "deferred": []}
        for hypothesis_id, item in hypotheses.items():
            verdict = verdicts.get(hypothesis_id)
            status = verdict["status"] if verdict else "active"
            base = f"- {hypothesis_id} | {item['claim']} | Scope: {item['scope']}"
            if item.get("origin"):
                base += f" | Origin: {item['origin']}"
            if status == "confirmed":
                groups["confirmed"].append(f"{base} | Evidence: {', '.join(verdict['evidence'])}")
            elif status == "provisional":
                groups["provisional"].append(
                    f"{base} | Evidence: {', '.join(verdict['evidence'])} | Pending: impact"
                )
            elif status == "deferred":
                proof = ", ".join(e["id"] for e in evidence[hypothesis_id]) or "none"
                if defer_collapse:
                    counts["deferred"] += 1
                    groups["deferred"].append(f"- {hypothesis_id} | deferred | {item['claim'][:40]}")
                else:
                    groups["deferred"].append(f"{base} | Evidence: {proof}")
            elif status in {"active", "inconclusive"}:
                roles = {e["role"] for e in evidence[hypothesis_id]}
                missing_roles = [role for role in REQUIRED_ROLES if role not in roles]
                missing = ", ".join(ROLE_LABELS[role] for role in missing_roles) or "none"
                ids = [e["id"] for e in evidence[hypothesis_id]]
                if evidence_cap and len(ids) > evidence_cap:
                    counts["evidence_collapsed"] += len(ids) - evidence_cap
                    proof = ", ".join(ids[-evidence_cap:]) + f" ... {len(ids)} total"
                else:
                    proof = ", ".join(ids) or "none"
                groups["active"].append(
                    f"{base} | Disprove if: {'; '.join(item['disprove_if'])} | Evidence: {proof} | Missing: {missing}"
                )
        return groups, counts

    def assemble(groups, markers):
        lines = ["[Case Board v1]", "Integrity: PASS", "Ledger: case/ledger.jsonl",
                 "Report: case/evidence-validation.md", ""]
        lines.extend(markers)
        for title, key in (("Confirmed facts", "confirmed"), ("Confirmed - impact pending", "provisional"),
                           ("Active / inconclusive hypotheses", "active"), ("Deferred hypotheses", "deferred")):
            lines.extend([title, *(groups[key] or ["- none"]), ""])
        lines.extend(["Errors", "- none"])
        return "\n".join(lines).rstrip() + "\n"

    groups, _ = build(False, None)
    full = assemble(groups, [])
    if len(full) <= BOARD_LIMIT:
        return full
    groups, counts = build(True, None)
    markers = []
    if counts["deferred"]:
        markers.append(f"Collapsed: {counts['deferred']} deferred hypotheses")
    if markers:
        markers.append("")
    level1 = assemble(groups, markers)
    if len(level1) <= BOARD_LIMIT:
        return level1
    groups, counts = build(True, 3)
    markers = []
    if counts["deferred"]:
        markers.append(f"Collapsed: {counts['deferred']} deferred hypotheses")
    if counts["evidence_collapsed"]:
        markers.append(f"Collapsed: {counts['evidence_collapsed']} active-hypothesis evidence entries")
    if markers:
        markers.append("")
    level2 = assemble(groups, markers)
    if len(level2) <= BOARD_LIMIT:
        return level2
    raise LedgerError(
        f"Board overflow: still {len(level2)} characters after collapsing, over the {BOARD_LIMIT} limit; "
        "resolve stale hypotheses or shorten summaries"
    )


def error_board(error):
    message = " ".join(str(error).split())
    overflow = message.startswith("Board overflow")
    if overflow:
        integrity = "PASS\nBoard: overflow"
        action = "Full state was not silently truncated. Resolve stale records or shorten summaries."
    elif isinstance(error, ReportWriteError):
        integrity = "PASS\nReport write: FAILED"
        action = "The ledger remains the single source of truth; rerun `render` later to regenerate the report."
    else:
        integrity = "FAILED"
        action = "Do not trust or modify this case until `verify` passes."
    return (f"[Case Board v1]\nIntegrity: {integrity}\nLedger: case/ledger.jsonl\n"
            f"Report: case/evidence-validation.md\n\nErrors\n- {message}\n- {action}\n")

def md(value):
    return " ".join(str(value).split()).replace("|", "\\|")


def markdown(records, blackboard):
    hypotheses, evidence, verdicts = derive_state(records)
    lines = ["# Evidence Validation", "", "> Generated from `case/ledger.jsonl`. Do not edit this file manually.",
             "", "<!-- BLACKBOARD:BEGIN -->", "", "## Live board", "", "```text",
             blackboard.removeprefix("[Case Board v1]\n").rstrip(), "```", "",
             "<!-- BLACKBOARD:END -->", "", "## Detailed Evidence Chains", ""]
    if not hypotheses:
        lines.append("_No hypotheses recorded._")
    for hypothesis_id, item in hypotheses.items():
        verdict = verdicts.get(hypothesis_id)
        lines += [f"### {hypothesis_id} — {md(item['claim'])}", "", f"- **Scope:** {md(item['scope'])}",
                  f"- **Current status:** `{verdict['status'] if verdict else 'active'}`",
                  f"- **Disprove if:** {'; '.join(md(x) for x in item['disprove_if'])}", "",
                  "| Evidence | Role | Effect | Summary | Artifact |", "|---|---|---|---|---|"]
        for proof in evidence[hypothesis_id]:
            lines.append(f"| {proof['id']} | {proof['role']} | {proof['effect']} | {md(proof['summary'])} | `{md(proof['artifact'])}` |")
        if not evidence[hypothesis_id]:
            lines.append("| — | — | — | No evidence | — |")
        lines.append("")
        if verdict:
            lines += [f"**Latest verdict {verdict['id']}:** {md(verdict['reason'])}", ""]
    lines += ["## Artifact Integrity", "", "| Evidence | Artifact | SHA-256 | Result |", "|---|---|---|---|"]
    proofs = [r for r in records if r["type"] == "evidence"]
    lines += ([f"| {p['id']} | `{md(p['artifact'])}` | `{p['sha256']}` | PASS |" for p in proofs]
              or ["| — | — | — | No artifacts |"])
    lines += ["", "## Verdict History", "", "| Verdict | Hypothesis | Status | Evidence | Reason |",
              "|---|---|---|---|---|"]
    verdict_history = [r for r in records if r["type"] == "verdict"]
    lines += ([f"| {v['id']} | {v['hypothesis']} | {v['status']} | {','.join(v['evidence'])} | {md(v['reason'])} |"
               for v in verdict_history] or ["| — | — | — | — | No verdicts |"])
    lines += ["", "## Deviations from skills", "", "| Record | Type | Deviates from | Why |", "|---|---|---|---|"]
    deviations = [r for r in records if r.get("deviates_from")]
    lines += ([f"| {r['id']} | {r['type']} | `{md(r['deviates_from'])}` | {md(r.get('deviation_note') or '—')} |"
               for r in deviations] or ["| — | — | — | No deviations recorded |"])
    return "\n".join(lines).rstrip() + "\n"


def stage_report(report, text):
    try:
        descriptor, name = tempfile.mkstemp(
            dir=report.parent,
            prefix=f".{report.name}.",
            suffix=".tmp",
        )
    except OSError as exc:
        raise ReportWriteError(f"cannot create report temp file: {exc}") from exc
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception as exc:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        if isinstance(exc, OSError):
            raise ReportWriteError(f"report temp file write failed: {exc}") from exc
        raise
    return temporary


def publish_report(temporary, report, attempts=5, delay=0.05):
    for attempt in range(attempts):
        try:
            os.replace(temporary, report)
            return
        except PermissionError as exc:
            if attempt + 1 == attempts:
                raise ReportWriteError(
                    f"report replace failed (retried {attempts} times): {exc}"
                ) from exc
            time.sleep(delay * (attempt + 1))
        except OSError as exc:
            raise ReportWriteError(f"report replace failed: {exc}") from exc


def write_report(case, text):
    report = paths(case)[2]
    try:
        if report.read_text(encoding="utf-8") == text:
            return report
    except (OSError, UnicodeError):
        pass
    temporary = stage_report(report, text)
    try:
        publish_report(temporary, report)
    finally:
        temporary.unlink(missing_ok=True)
    return report


def render(case):
    ensure_case(case)
    records = verified(case)
    blackboard = render_blackboard(records)
    return records, blackboard, write_report(case, markdown(records, blackboard))


def append(case, record):
    ensure_case(case)
    ledger, report = paths(case)[1:]
    records = read_records(ledger)
    validate(case, records)
    updated = [*records, record]
    validate(case, updated)
    blackboard = render_blackboard(updated)
    report_text = markdown(updated, blackboard)
    temporary = stage_report(report, report_text)
    try:
        with ledger.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        publish_report(temporary, report)
    finally:
        temporary.unlink(missing_ok=True)
    return updated


def repair(case):
    ledger = paths(case)[1]
    try:
        verified(case)
    except LedgerError as original:
        message = str(original)
    else:
        raise LedgerError("ledger tail is not damaged")
    if not any(token in message for token in ("invalid JSON", "not valid UTF-8", "blank lines")):
        raise LedgerError("repair-tail only handles a syntactically damaged final line")
    data = ledger.read_bytes()
    lines = data.splitlines(keepends=True)
    if len(lines) < 2:
        raise LedgerError("cannot repair a ledger with no complete line")
    temporary = ledger.with_suffix(".jsonl.repaired")
    temporary.write_bytes(b"".join(lines[:-1]))
    try:
        validate(case, read_records(temporary))
    except Exception as exc:
        temporary.unlink(missing_ok=True)
        raise LedgerError("damage is not confined to the final line") from exc
    stamp = datetime.now().strftime("%Y%m%d%H%M%S%f")
    backup = ledger.with_name(f"ledger.jsonl.bak-{stamp}")
    shutil.copy2(ledger, backup)
    os.replace(temporary, ledger)
    render(case)
    return backup


def lens_fields(args):
    """Optional lens-not-boundary fields for hypothesis/evidence records.

    origin default: "skill" when the record references a library skill
    (--deviates-from given), otherwise "model". Fields are always written on
    new records; records created by older versions simply lack them (legacy).
    """
    origin = args.origin or ("skill" if args.deviates_from else "model")
    fields = {"origin": origin}
    if args.deviates_from:
        fields["deviates_from"] = args.deviates_from
    if args.deviation_note:
        fields["deviation_note"] = args.deviation_note
    return fields


def make_record(args):
    common = {"v": SCHEMA_VERSION, "type": args.command, "id": args.id, "at": args.at or now()}
    if args.command == "hypothesis":
        return {**common, "claim": args.claim, "scope": args.scope, "disprove_if": args.disprove_if,
                **lens_fields(args)}
    if args.command == "evidence":
        case = paths(args.case)[0]
        artifact = resolve_artifact(case, args.artifact)
        return {**common, "hypothesis": args.hypothesis, "role": args.role, "effect": args.effect,
                "artifact": Path(args.artifact).as_posix(), "sha256": args.sha256 or digest(artifact),
                "summary": args.summary, **lens_fields(args)}
    return {**common, "hypothesis": args.hypothesis, "status": args.status,
            "evidence": args.evidence, "reason": args.reason}


def cli():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    def command(name):
        item = commands.add_parser(name)
        item.add_argument("case")
        return item

    hypothesis = command("hypothesis")
    for flag in ("id", "claim", "scope"):
        hypothesis.add_argument(f"--{flag}", required=True)
    hypothesis.add_argument("--disprove-if", action="append", required=True)
    hypothesis.add_argument("--at")

    evidence = command("evidence")
    for flag in ("id", "hypothesis", "artifact", "summary"):
        evidence.add_argument(f"--{flag}", required=True)
    evidence.add_argument("--role", choices=sorted(ROLES), required=True)
    evidence.add_argument("--effect", choices=sorted(EFFECTS), required=True)
    evidence.add_argument("--sha256")
    evidence.add_argument("--at")

    for item in (hypothesis, evidence):
        item.add_argument("--origin", choices=sorted(ORIGINS),
                          help="hypothesis provenance; default: 'skill' when --deviates-from "
                               "is given (record references a library skill), else 'model'")
        item.add_argument("--deviates-from", metavar="SKILL_PATH",
                          help="library skill path the target behavior contradicts")
        item.add_argument("--deviation-note",
                          help="why the skill did not apply (requires --deviates-from)")

    verdict = command("verdict")
    for flag in ("id", "hypothesis", "reason"):
        verdict.add_argument(f"--{flag}", required=True)
    verdict.add_argument("--status", choices=sorted(STATUSES), required=True)
    verdict.add_argument("--evidence", nargs="+", required=True)
    verdict.add_argument("--at")

    verify = command("verify")
    verify.add_argument("--repair-tail", action="store_true")
    verify.add_argument("--report", action="store_true")
    command("render")
    context = command("context")
    context.add_argument("--plain", action="store_true")
    return root


def delta(record, records):
    kind, record_id = record["type"], record["id"]
    if kind == "hypothesis":
        return (f"Hypothesis {record_id} added.\nBoard changes:\n"
                f"- {record_id} is now active\n- Scope: {record['scope']}")
    _, evidence, verdicts = derive_state(records)
    hypothesis_id = record["hypothesis"]
    latest = verdicts.get(hypothesis_id)
    status = latest["status"] if latest else "active"
    status_label = STATUS_LABELS[status]
    if kind == "verdict":
        return (f"Verdict {record_id} added.\nBoard changes:\n- {hypothesis_id} is now {status_label}\n"
                f"- Evidence: {', '.join(record['evidence'])}")
    roles = {item["role"] for item in evidence[hypothesis_id]}
    missing = ", ".join(ROLE_LABELS[role] for role in REQUIRED_ROLES if role not in roles) or "none"
    role_label = ROLE_LABELS[record["role"]]
    return (f"Evidence {record_id} added.\nBoard changes:\n"
            f"- {hypothesis_id} gained {role_label} evidence {record_id}\n"
            f"- {hypothesis_id} remains {status_label}\n- Missing: {missing}")


def main(argv=None):
    args = cli().parse_args(argv)
    case = paths(args.case)[0]
    try:
        if args.command in TYPES:
            record = make_record(args)
            print(delta(record, append(case, record)))
        elif args.command == "verify":
            if args.repair_tail:
                print(f"Tail repaired. Backup: {repair(case)}")
            records = verified(case)
            if args.report:
                report_gate(records)
                print(f"REPORT gate: PASS ({len(records)} records)")
                # Soft check (warning, never a fail): anchoring on the library.
                origins = [r["origin"] for r in records
                           if r["type"] == "hypothesis" and r.get("origin")]
                if origins and all(o == "skill" for o in origins):
                    print("WARNING: all hypotheses are skill-originated; possible anchoring — "
                          "document why no model-originated hypotheses were pursued",
                          file=sys.stderr)
            else:
                print(f"Integrity: PASS ({len(records)} records)")
        elif args.command == "render":
            print(render(case)[2])
        else:
            try:
                _, blackboard, _ = render(case)
            except (LedgerError, OSError) as exc:
                blackboard = error_board(exc)
            if args.plain:
                print(blackboard, end="")
            else:
                print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                                          "additionalContext": blackboard}}, ensure_ascii=False))
        return 0
    except (LedgerError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())