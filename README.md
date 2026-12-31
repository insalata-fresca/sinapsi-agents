# Sinapsi Review (`v0.1.1`)

**It checks the paperwork of an AI code review. It does not judge whether a finding is true.**

`sinapsi-review.mjs` is a standalone, single-file, read-only check of structured AI code-review findings: which commit they belong to, whether their citations exist and whether required checks were reported. It runs locally on any Git repository with **Node >= 20** and **Git**, with zero external dependencies and zero `node_modules`.

## Measured on 31 December 2026: it changed no pass or stop decision

I took 120 AI reviews of 20 private pull requests with planted defects, supplied the right commit for each, and ran them through v0.1.1.

- **Decisions:** all 85 reviews with a `high` finding stopped (37 `FAIL`, 48 `INCONCLUSIVE`) and the other 35 passed. The severity alone decides the same. Stale commits were not part of the replay, so it does not show what the commit check is worth.
- **Citation check: failed.** All 394 cited files and lines existed, and it flagged 285 of them: 192 had no matching name within three lines, and 93 used dotted names such as `Class.Method`, which do not occur in the file in that form.
- **Result:** no v0.2 is planned. v0.1.1 stays available as it is.

## Four ways to get a misleading `PASS`

| Input | What happens | What to do |
|---|---|---|
| The change edits `.sinapsi/policy.json` | By default the policy is read from the checkout, even when `--head` selects another commit, so a change can empty it | Pass `--policy` with a trusted copy from outside the checkout |
| No `--base` | The base defaults to the selected commit's first parent, or the empty tree if no parent resolves, so earlier commits can be missed | Always pass `--base` |
| Severity words such as `major`, `severe`, `must-fix` | Every unknown word counts as advice | List the words of your reviewer in `blocking_severities`. The list replaces the defaults, so repeat them: `blocking`, `blocker`, `critical`, `high`, `error`, `p0`, `p1` |
| Protected paths written as `infra`, `./infra/**`, `/infra/**` or `infra/{a,b}` | They miss `infra/a`, and no warning is given | Write `infra/**` for a folder |

## What v0.1.1 does (and does not do)

- **Deterministic verification only (`$0`, zero model calls):** `v0.1.1` ships `verify`, structured finding import, immutable `git show` citation grounding across `base_sha` and `head_sha`, pre/post snapshot hash and provenance checks, snapshot-bound `caller_reported` checks, JSON + Markdown receipts, a self-contained 5-case offline demo covering all four verdicts, and a bit-for-bit reproducible MIT release packager (`scripts/package-release.mjs`).
- **Unmeasured claims stay unmeasured:** Precision/recall impact against raw AI reviewers (such as ReviewBench's example `codex-cli` reviewer at equal model and budget) was never measured.

## Verdicts

The table and the rules below describe the intended contract. The four inputs above get around it.

| Verdict | Exit code | Meaning |
|---|---:|---|
| `PASS` | `0` | Snapshot intact, attested provenance (`verdict_qualifier: "attested"`), all required checks pass on the exact snapshot, zero blocking findings remain. With `--allow-unattested` and no `source_snapshot`, emits a clearly downgraded `verdict_qualifier: "degraded_unattested"` plus a `trust_note` warning. |
| `FAIL` | `1` | Required check failed or at least one blocking finding was grounded on the snapshot. |
| `INCONCLUSIVE` | `2` | Fail-closed: a blocking finding is `ungrounded` or `unverified`, a required check is `not_run` or lacks snapshot binding, or an otherwise passing review omitted `source_snapshot` without `--allow-unattested`. |
| `STALE` | `3` | Snapshot drifted between pre-check and post-check, dirty working tree rejected without `--allow-dirty`, or imported findings/checks snapshot mismatches the target snapshot. |
| `USAGE_ERROR` | `4` | Invalid CLI flags, malformed JSON/policy/checks/snapshot, or unsafe `--out` path. |

Key contract rules:

1. **Grounding is not refutation.** Missing symbols or out-of-bounds lines mark a finding `ungrounded` (distinguishing code deleted or moved between `base_sha` and `head_sha` from symbols absent in both). It never auto-marks `refuted`.
2. **Missing provenance does not pass by default.** A mismatched `source_snapshot` returns `STALE`, a malformed SHA returns `USAGE_ERROR`, and a missing one turns an otherwise passing review into `INCONCLUSIVE (exit 2)`. On dirty trees, attestation requires both `head_sha` and `diff_sha256`. With `--allow-unattested`, an otherwise passing review lacking attestation receives a degraded `PASS` with a `TRUST WARNING`. An attested pass stays attested.
3. **Caller-reported checks are explicitly separated and snapshot-bound.** Built-in checks carry `source: "sinapsi_deterministic"`. Imported `--checks` carry `source: "caller_reported"` (self-asserted by the caller, never re-executed). Required caller checks need a matching snapshot (`head_sha` on clean trees, plus `diff_sha256` on dirty trees). Unbound checks become `not_run` and prevent `PASS`. Mismatched snapshots return `STALE`. Optional flat checks without snapshot binding are recorded with `snapshot_bound: false` and do not gate.
4. **Trust boundary for Git repositories.** Built for trusted local or CI checkouts. Git runs with optional locks, fsmonitor and hooks disabled. Diff commands also pass `--no-ext-diff` and `--no-textconv`. Custom `.gitattributes` clean filters in hostile untrusted repositories remain outside the threat model. Command fields in findings are never executed (citation paths are passed to Git only as non-shell object arguments), and `--out` refuses any path inside the target repository, its `.git` directory, or its shared `--git-common-dir`.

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

See [packages/sinapsi-review/QUICKSTART.md](packages/sinapsi-review/QUICKSTART.md) for the standalone user guide. It ships inside the v0.1.1 archive and is unchanged, so it and `--help` still use the old name "fail-closed verification layer".

## License

MIT. See [LICENSE](LICENSE).
