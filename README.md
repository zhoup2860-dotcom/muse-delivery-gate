# muse-delivery-gate (public gate repo)

External delivery gate. A complex task counts as delivered only when CI here
is green for its manifest: independent review verdict + ledger receipt hash
anchor + deliverable sha256 binding, checked by `delivery_gate.py` in
GitHub Actions — a fact decided by GitHub, not by the agent.

Rules:
- No ledger content, no private data, no ROM/binaries in this repo.
  Only gate script, workflows, hash manifests, redacted verdict summaries,
  receipt-hash anchors.
- Changing `delivery_gate.py` or workflows requires owner approval
  (CODEOWNERS + branch protection).
- Chat-sent files without a green CI link are not deliveries.

Honest limit: verdict honesty still relies on the reviewer + owner
spot-checks. GitHub guarantees the gate ran, the artifact was not swapped,
and records were not rewritten — not that the verdict itself is true.
