# Sinapsi Review (`v0.1.1`) Quickstart

Standalone, read-only, fail-closed verification layer for structured AI code-review findings.
Requirements: **Node >= 20**, **Git**, and `tar` (`sha256sum` on Linux or `shasum -a 256` on macOS). Zero `npm install`, zero `node_modules`, zero global CLI config changes.

## 1. Verify archive, extract, and check version

From the directory containing `sinapsi-review-v0.1.1.tar.gz` and `SHA256SUMS`:

```bash
sha256sum -c SHA256SUMS
# On macOS: shasum -a 256 -c SHA256SUMS

tar -xzf sinapsi-review-v0.1.1.tar.gz
cd sinapsi-review-v0.1.1
sha256sum -c SHA256SUMS
node ./sinapsi-review.mjs --version
# sinapsi-review 0.1.1
```

## 2. Run the `$0` offline 5-case demo (zero model calls)

Exercises all four verdicts (`PASS`, `FAIL`, `INCONCLUSIVE`, `STALE`) in an isolated temporary Git repository and writes all five receipts to `./demo-out`:

```bash
node ./sinapsi-review.mjs verify --demo --out ./demo-out
```

Expected demo outcomes:
- `01-clean-pass`: `PASS` (`exit 0`, `verdict_qualifier: "attested"`)
- `02-grounded-blocking`: `FAIL` (`exit 1`, grounded blocker, embedded shell command ignored)
- `03-ungrounded-citation`: `INCONCLUSIVE` (`exit 2`, deleted symbol is `ungrounded`, never `PASS` or `refuted`)
- `04-required-check-not-run`: `INCONCLUSIVE` (`exit 2`, omitted required check is `not_run`, never `not_applicable`)
- `05-stale-snapshot`: `STALE` (`exit 3`, imported `source_snapshot` mismatch)

## 3. Verify findings against your own repository (read-only)

Set `TARGET_REPO` to a clean Git repository you want to check, create `./review-findings.json` with a full commit SHA in `source_snapshot`, and run verification with `--out` pointing **outside** `TARGET_REPO`:

```bash
TARGET_REPO=/path/to/your/repo
HEAD_SHA=$(git -C "$TARGET_REPO" rev-parse HEAD)

cat <<EOF > ./review-findings.json
{
  "tool": "codex-cli",
  "source_snapshot": { "head_sha": "${HEAD_SHA}" },
  "findings": []
}
EOF

node ./sinapsi-review.mjs verify \
  --repo "$TARGET_REPO" \
  --findings ./review-findings.json \
  --out ./receipt-out
```

Key provenance rules:
- **Unattested findings fail closed by default:** Omitting `source_snapshot` returns `INCONCLUSIVE (exit 2)`. Pass `--allow-unattested` only when explicitly opting into a **degraded** `PASS` (`verdict_qualifier: "degraded_unattested"`, flagged with `trust_note` and a Markdown `TRUST WARNING`).
- **Full commit IDs required:** `base_sha` and `head_sha` must be full 40-character (SHA-1) or 64-character (SHA-256) hex IDs without whitespace. `head_sha` is required to attest commit identity (`diff_sha256` alone is unattested).
- **Dirty working trees (`--allow-dirty`):** Uncommitted changes cannot be attested by `head_sha` alone; both findings and `--checks` require matching `head_sha` AND `diff_sha256` (which hashes tracked diffs plus untracked file type, executable mode, and contents).

If your repository declares `.sinapsi/policy.json` with `required_checks`, pass snapshot-bound caller-reported check results via `--checks`:

```bash
cat <<EOF > ./checks.json
{
  "snapshot": { "head_sha": "${HEAD_SHA}" },
  "checks": { "unit_tests": { "status": "pass", "detail": "All tests passed" } }
}
EOF

node ./sinapsi-review.mjs verify \
  --repo "$TARGET_REPO" \
  --findings ./review-findings.json \
  --checks ./checks.json \
  --out ./receipt-out
```

Caller-reported checks are self-asserted by the caller (never re-executed by `sinapsi-review`). Required checks fail closed as `not_run` (`INCONCLUSIVE`) unless bound to the exact target snapshot (`head_sha` on clean trees; `head_sha` + `diff_sha256` on dirty trees). Optional flat checks without snapshot binding are recorded with `snapshot_bound: false` and do not gate, while any snapshot mismatch in `--checks` (required or optional) aborts `STALE (exit 3)`.

## 4. Trust boundary and uninstall

- Designed for trusted local or CI repositories. Every Git call disables hooks, fsmonitor, external diffs, and textconv; custom `.gitattributes` clean filters in untrusted repositories are outside the threat model.
- Command fields embedded inside findings are never executed.
- Clean uninstall from the parent directory:

```bash
cd ..
rm -rf ./sinapsi-review-v0.1.1
```

Zero global files are created or modified.
