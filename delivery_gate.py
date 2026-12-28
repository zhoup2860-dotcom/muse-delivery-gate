#!/usr/bin/env python3
"""Delivery proof gate (完成证明门), user approved 2026-12-27.

A complex task may not be claimed complete / delivered unless a manifest
binds the deliverable(s) to two machine-checkable proofs:
  1. review verdict file from an independent reviewer
     {task_id, verdict: pass|conditional_pass|fail,
      items: [{item, verdict: pass|fail|unverified, evidence}],
      deliverable_sha256: {path: sha256}}
  2. ledger receipt from the independent third-party recorder, issued
     BEFORE delivery {task_id, ledger_entry_hash, registered_at}
     (receipt proves registration only; ledger content is never read here)

Manifest: {task_id, frozen_version, required_items: [item_id...],
           deliverables: [path...], review_file, ledger_receipt_file}
Review and receipt must both carry the same frozen_version and the
manifest_sha256 (digest of the {path: sha256} map, sorted compact JSON).
Review items must exactly cover required_items: no missing, duplicate,
or extra items; a required item judged unverified blocks release
(charter 完成证明门; fixed 2026-12-28 after independent review found
the gate released unverified/missing/duplicate items and stale receipts).
Paths may be absolute, ~-prefixed, or relative to home.

Exit 0 = release; 2 = blocked (reasons printed); 1 = usage/IO error.
This gate stops skipped review and post-review deliverable swapping.
It cannot stop colluding fake proofs; three-party separation + user
spot-checks are the countermeasure (stated honestly in the charter).
"""
import argparse, hashlib, json, re, sys, tempfile
from pathlib import Path

HOME = Path.home()
HEX64 = re.compile(r"^[0-9a-f]{64}$")

def resolve(p):
    p = Path(str(p)).expanduser()
    if p.is_absolute():
        return p
    cwd_p = Path.cwd() / p
    return cwd_p if cwd_p.exists() else HOME / p

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def manifest_digest(actual):
    blob = json.dumps(actual, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()

def load_json(p, label, problems):
    try:
        data = json.loads(Path(p).read_text())
    except Exception as e:
        problems.append(f"{label} unreadable: {e}")
        return None
    if not isinstance(data, dict):
        problems.append(f"{label} is not a JSON object (空证明/类型错误，拒绝)")
        return None
    return data

def check(manifest_path):
    problems, notes = [], []
    man = load_json(manifest_path, "manifest", problems)
    if man is None:
        return problems, notes
    task_id = str(man.get("task_id", "")).strip()
    if not task_id:
        problems.append("manifest missing task_id")
    frozen_version = man.get("frozen_version")
    if frozen_version is None or str(frozen_version).strip() == "":
        problems.append("manifest missing frozen_version (冻结清单版本缺失)")
    required_items = [str(i) for i in (man.get("required_items") or [])]
    if not required_items:
        problems.append("manifest lists no required_items (冻结必验清单缺失)")
    if len(set(required_items)) != len(required_items):
        problems.append("manifest required_items has duplicates")
    deliverables = man.get("deliverables") or []
    if not deliverables:
        problems.append("manifest lists no deliverables")
    actual = {}
    for d in deliverables:
        p = resolve(d)
        if not p.is_file():
            problems.append(f"deliverable missing: {d}")
        else:
            actual[str(d)] = sha(p)

    # Proof 1: reviewer verdict bound to deliverable hashes
    review = None
    if not man.get("review_file"):
        problems.append("missing review verdict file (纠察判定证明缺失)")
    else:
        rp = resolve(man["review_file"])
        if not rp.is_file():
            problems.append(f"review verdict file missing: {man['review_file']}")
        else:
            review = load_json(rp, "review verdict", problems)
    digest = manifest_digest(actual) if actual else ""
    if review is not None:
        if str(review.get("task_id", "")) != task_id:
            problems.append("review task_id mismatch")
        if str(review.get("frozen_version", "")) != str(frozen_version):
            problems.append("review frozen_version mismatch (旧版判定?)")
        if str(review.get("manifest_sha256", "")) != digest:
            problems.append("review manifest_sha256 mismatch (清单摘要不符)")
        verdict = str(review.get("verdict", ""))
        if verdict not in ("pass", "conditional_pass"):
            problems.append(f"review verdict not releasable: {verdict!r}")
        items = review.get("items") or []
        if not items:
            problems.append("review has no per-item verdicts")
        seen = [str(it.get("item", "")) for it in items]
        if len(set(seen)) != len(seen):
            problems.append("review items have duplicate ids")
        for req in required_items:
            if req not in seen:
                problems.append(f"required item missing from review: {req}")
        for sid in seen:
            if sid not in required_items:
                problems.append(f"review item not in frozen required_items: {sid}")
        for it in items:
            v = str(it.get("verdict", ""))
            if v == "fail":
                problems.append(f"unremediated fail item: {it.get('item')}")
            elif v == "unverified":
                problems.append(f"required item unverified, cannot claim complete: {it.get('item')}")
            elif v != "pass":
                problems.append(f"unknown item verdict {v!r}: {it.get('item')}")
            if v == "pass" and not str(it.get("evidence", "")).strip():
                problems.append(f"pass item without evidence: {it.get('item')}")
        bound = review.get("deliverable_sha256") or {}
        for d, h in actual.items():
            if bound.get(d) != h:
                problems.append(f"deliverable hash not bound by review (swapped after review?): {d}")

    # Proof 2: ledger receipt (registration proof only, content never read)
    if not man.get("ledger_receipt_file"):
        problems.append("missing ledger receipt (台账回执缺失)")
    else:
        lp = resolve(man["ledger_receipt_file"])
        if not lp.is_file():
            problems.append(f"ledger receipt file missing: {man['ledger_receipt_file']}")
        else:
            receipt = load_json(lp, "ledger receipt", problems)
            if receipt is not None:
                if str(receipt.get("task_id", "")) != task_id:
                    problems.append("ledger receipt task_id mismatch")
                if str(receipt.get("frozen_version", "")) != str(frozen_version):
                    problems.append("ledger receipt frozen_version mismatch (旧版回执?)")
                if str(receipt.get("manifest_sha256", "")) != digest:
                    problems.append("ledger receipt manifest_sha256 mismatch (回执清单摘要不符)")
                if not HEX64.match(str(receipt.get("ledger_entry_hash", ""))):
                    problems.append("ledger receipt entry hash malformed")
                if not str(receipt.get("registered_at", "")).strip():
                    problems.append("ledger receipt missing registered_at")
    return problems, notes

def self_test():
    """14 cases: 1 release, 13 block (incl. top-level JSON null x3, 2026-12-28)."""
    results = []
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        art = td / "out.gba"; art.write_bytes(b"ROMv1")
        def fixture(name, items=None, review=True, receipt=True, tamper=False,
                    receipt_version=1, receipt_digest=None, review_task="t1"):
            digest = manifest_digest({str(art): sha(art)})
            man = {"task_id": "t1", "frozen_version": 1,
                   "required_items": ["A", "B"], "deliverables": [str(art)]}
            if review:
                rv = {"task_id": review_task, "frozen_version": 1,
                      "manifest_sha256": digest, "verdict": "pass",
                      "items": items if items is not None else [
                          {"item": "A", "verdict": "pass", "evidence": "sha ok"},
                          {"item": "B", "verdict": "pass", "evidence": "ran ok"}],
                      "deliverable_sha256": {str(art): sha(art)}}
                (td / "review.json").write_text(json.dumps(rv))
                man["review_file"] = str(td / "review.json")
            if receipt:
                rc = {"task_id": "t1", "frozen_version": receipt_version,
                      "manifest_sha256": receipt_digest or digest,
                      "ledger_entry_hash": "a" * 64,
                      "registered_at": "2026-12-28T03:00:00+08:00"}
                (td / "receipt.json").write_text(json.dumps(rc))
                man["ledger_receipt_file"] = str(td / "receipt.json")
            mp = td / f"{name}.json"; mp.write_text(json.dumps(man))
            if tamper:
                art.write_bytes(b"ROMv2-swapped")
            probs, notes = check(mp)
            if tamper:
                art.write_bytes(b"ROMv1")
            return probs
        def check_null(td, which):
            fixture("nullbase")
            if which == "manifest":
                p = td / "nullman.json"; p.write_text("null"); return check(p)[0]
            target = td / ("review.json" if which == "review" else "receipt.json")
            orig = target.read_text(); target.write_text("null")
            probs = check(td / "nullbase.json")[0]; target.write_text(orig); return probs
        P = lambda i: {"item": i, "verdict": "pass", "evidence": "ok"}
        cases = [
            ("complete proofs -> release", fixture("ok"), False),
            ("missing review -> blocked", fixture("noreview", review=False), True),
            ("missing receipt -> blocked", fixture("noreceipt", receipt=False), True),
            ("fail item -> blocked", fixture("fail", items=[P("A"),
                {"item": "B", "verdict": "fail", "evidence": "bad"}]), True),
            ("deliverable swapped -> blocked", fixture("tamper", tamper=True), True),
            ("receipt wrong task -> blocked", fixture("rtask", review_task="t2"), True),
            ("required unverified -> blocked", fixture("unv", items=[P("A"),
                {"item": "B", "verdict": "unverified", "evidence": ""}]), True),
            ("required item missing -> blocked", fixture("miss", items=[P("A")]), True),
            ("duplicate item -> blocked", fixture("dup", items=[P("A"), P("A"), P("B")]), True),
            ("stale receipt version -> blocked", fixture("stale", receipt_version=0), True),
            ("receipt digest mismatch -> blocked",
             fixture("rdigest", receipt_digest="b" * 64), True),
            ("manifest null -> blocked", check_null(td, "manifest"), True),
            ("review null -> blocked", check_null(td, "review"), True),
            ("receipt null -> blocked", check_null(td, "receipt"), True),
        ]
        for label, probs, should_block in cases:
            results.append((label, bool(probs) == should_block))
    for name, ok in results:
        print(f"- {'PASS' if ok else 'FAIL'}: {name}")
    passed = sum(1 for _, ok in results if ok)
    print(f"self-test {passed}/{len(results)}")
    return 0 if passed == len(results) else 2

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest", nargs="?", help="delivery manifest JSON")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.manifest:
        print("usage: delivery_gate.py <manifest.json> | --self-test")
        return 1
    problems, notes = check(resolve(args.manifest))
    for n in notes:
        print(n)
    if problems:
        print("BLOCKED (完成证明门未过，禁止宣称完成/发送交付物):")
        for p in problems:
            print(" -", p)
        return 2
    print("RELEASE (纠察判定+台账回执齐全且哈希绑定一致)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
