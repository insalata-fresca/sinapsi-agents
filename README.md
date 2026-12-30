# Sinapsi Review (`v0.1.1`)

**Do not build another AI reviewer. Build a trustworthy verification layer for AI reviews.**

`sinapsi-review.mjs` is a standalone, single-file, read-only verification gate for structured AI code-review findings. It runs locally on any Git repository with **Node >= 20** and **Git**, with zero external dependencies and zero `node_modules`.

## What v0.1.1 does (and does not do)

- **Deterministic verification only (`$0`, zero model calls):** `v0.1.1` ships `verify`, structured finding import, immutable `git show` citation grounding across `base_sha` and `head_sha`, pre/post snapshot hash and provenance checks, snapshot-bound `caller_reported` checks, JSON + Markdown receipts, a self-contained 5-case offline demo covering all four verdicts, and a bit-for-bit reproducible MIT release packager (`scripts/package-release.mjs`).
- **Deferred to v0.2:** Model-based independent verification, `run --provider` (with explicit budgets and permissions), and thin CLI plugins for specific agent harnesses.
- **Unmeasured claims stay unmeasured:** Precision/recall impact against raw AI reviewers (such as ReviewBench's example `codex-cli` reviewer at equal model and budget) is an open falsifying test, not a claimed result.

## Fail-closed contract

| Verdict | Exit code | Meaning |
|---|---:|---|
| `PASS` | `0` | Snapshot intact, attested provenance (`verdict_qualifier: "attested"`), all required checks pass on the exact snapshot, zero blocking findings remain. With explicit `--allow-unattested`, emits a clearly downgraded `verdict_qualifier: "degraded_unattested"` plus a `trust_note` warning. |
| `FAIL` | `1` | Required check failed or at least one blocking finding was grounded on the snapshot. |
| `INCONCLUSIVE` | `2` | Fail-closed: a blocking finding is `ungrounded` or `unverified`, a required check is `not_run` or lacks snapshot binding, or imported findings omitted `source_snapshot` without `--allow-unattested`. |
| `STALE` | `3` | Snapshot drifted between pre-check and post-check, dirty working tree rejected without `--allow-dirty`, or imported findings/checks snapshot mismatches the target snapshot. |
| `USAGE_ERROR` | `4` | Invalid CLI flags, malformed JSON/policy/checks/snapshot, or unsafe `--out` path. |

Key contract rules:

1. **Grounding is not refutation.** Missing symbols or out-of-bounds lines mark a finding `ungrounded` (distinguishing code deleted or moved between `base_sha` and `head_sha` from symbols absent in both). It never auto-marks `refuted`.
2. **Unattested provenance fails closed by default.** Findings without a matching full-SHA `source_snapshot` (including `head_sha`) return `INCONCLUSIVE (exit 2)`. Dirty working trees (`--allow-dirty`) require both `head_sha` and `diff_sha256` (hashing tracked diffs plus untracked file type, executable mode, and contents). Passing `--allow-unattested` opts into a visually and structurally degraded `PASS` (`verdict_qualifier: "degraded_unattested"`, `[DEGRADED: unattested provenance]` headline, and `TRUST WARNING` callout).
3. **Caller-reported checks are explicitly separated and snapshot-bound.** Built-in checks carry `source: "sinapsi_deterministic"`. Imported `--checks` carry `source: "caller_reported"` (self-asserted by the caller, never re-executed). Required checks MUST declare a matching `snapshot` (`head_sha` on clean trees; `head_sha` + `diff_sha256` on dirty trees) or fail closed as `not_run` (`INCONCLUSIVE`). Optional flat checks without snapshot binding are recorded with `snapshot_bound: false` and do not gate, while any mismatched `snapshot` in `--checks` aborts `STALE`.
4. **Trust boundary for Git repositories.** Built for trusted local or CI checkouts. Every Git call passes `--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `diff.external=`, `--no-ext-diff`, and `--no-textconv`. Custom `.gitattributes` clean filters in hostile untrusted repositories remain outside the threat model. Command fields in findings are never executed (citation paths are passed to Git only as non-shell object arguments), and `--out` refuses any path inside the target repository, its `.git` directory, or its shared `--git-common-dir`.

## Build and test the installable v0.1.1 release package

Requirements: **Node >= 20**, **Git**, GNU `tar`, and `sha256sum` (`shasum -a 256` on macOS).

```bash
# 1. Run full test suite (includes clean-profile reproducible tarball install/uninstall proof)
node --test packages/sinapsi-review/test/*.test.mjs

# 2. Build the bit-for-bit reproducible release package into ./dist
node scripts/package-release.mjs --out ./dist

# 3. Verify and unpack into a unique temporary directory
(cd ./dist && sha256sum -c SHA256SUMS)
tmp=$(mktemp -d) || exit 1
tar -xzf ./dist/sinapsi-review-v0.1.1.tar.gz -C "$tmp"
(cd "$tmp/sinapsi-review-v0.1.1" && sha256sum -c SHA256SUMS && node ./sinapsi-review.mjs verify --demo --out "$tmp/demo-out")

# 4. Exact uninstall (zero global config touched)
rm -rf "$tmp"
```

See [packages/sinapsi-review/QUICKSTART.md](packages/sinapsi-review/QUICKSTART.md) for the standalone user guide.

## License

MIT. See [LICENSE](LICENSE).
