import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  EXIT_CODES,
  parseCliArgs,
  renderMarkdownReceipt,
  runDemoSuite,
  verifyReview,
} from "../sinapsi-review.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "..", "sinapsi-review.mjs");

function makeTempRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-test-repo-"));
  const git = (args) =>
    execFileSync("git", args, { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  git(["init", "-q", "-b", "main"]);
  git(["config", "user.name", "Test"]);
  git(["config", "user.email", "test@example.invalid"]);

  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(dir, "src", "auth.js"),
    [
      "export function verifyToken(token) {",
      "  return legacyParse(token);",
      "}",
      "",
      "function legacyParse(token) {",
      "  return Boolean(token);",
      "}",
      "",
    ].join("\n"),
    "utf8"
  );
  fs.writeFileSync(path.join(dir, "src", "obsolete.js"), "export const OLD = 1;\n", "utf8");
  git(["add", "."]);
  git(["commit", "-q", "-m", "base"]);
  const baseSha = git(["rev-parse", "HEAD"]).trim();

  fs.writeFileSync(
    path.join(dir, "src", "auth.js"),
    [
      "export function verifyToken(token) {",
      "  return decodeJwt(token);",
      "}",
      "",
      "export function decodeJwt(token) {",
      "  if (token === 'none') return true;",
      "  return token.length > 10;",
      "}",
      "",
      "export function movedHelper() {",
      "  return 42;",
      "}",
      "",
    ].join("\n"),
    "utf8"
  );
  fs.rmSync(path.join(dir, "src", "obsolete.js"));
  git(["add", "-A"]);
  git(["commit", "-q", "-m", "head"]);
  const headSha = git(["rev-parse", "HEAD"]).trim();

  return {
    dir,
    baseSha,
    headSha,
    git,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

test("grounded blocking finding -> FAIL (exit 1) and never executes finding commands", () => {
  const repo = makeTempRepo();
  const canary = path.join(os.tmpdir(), `sinapsi-canary-${process.pid}-${Date.now()}`);
  try {
    const receipt = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: {
        tool: "codex-cli",
        model: "test-model",
        source_snapshot: { base_sha: repo.baseSha, head_sha: repo.headSha },
        telemetry: { input_tokens: 1200, output_tokens: 300 },
        findings: [
          {
            id: "F1",
            severity: "blocking",
            path: "src/auth.js",
            line: 5,
            symbol: "decodeJwt()",
            message: "Accepts literal 'none' token.",
            repro_cmd: `touch ${canary}`,
          },
        ],
      },
      policy: { required_checks: ["unit_tests"] },
      checksInput: {
        snapshot: { base_sha: repo.baseSha, head_sha: repo.headSha },
        checks: { unit_tests: "pass" },
      },
    });

    assert.equal(receipt.verdict, "FAIL");
    assert.equal(receipt.verdict_qualifier, null);
    assert.equal(receipt.exit_code, EXIT_CODES.FAIL);
    assert.equal(receipt.provenance.status, "attested_match");
    assert.equal(receipt.checks_provenance.status, "attested_match");
    assert.equal(receipt.checks.unit_tests.source, "caller_reported");
    assert.equal(receipt.checks.unit_tests.snapshot_bound, true);
    assert.equal(receipt.checks.working_tree_clean.source, "sinapsi_deterministic");
    assert.equal(receipt.findings[0].grounding, "grounded");
    assert.equal(receipt.findings[0].in_diff_hunk, true);
    assert.equal(receipt.findings[0].evidence.embedded_command_ignored, true);
    assert.equal(receipt.boundary.finding_commands_executed, 0);
    assert.equal(receipt.boundary.embedded_commands_ignored, 1);
    assert.equal(fs.existsSync(canary), false);
    assert.deepEqual(receipt.telemetry.upstream_reviewer.cost_usd, { state: "missing", value: null });
    assert.deepEqual(receipt.telemetry.verifier.model_calls, { state: "zero", value: 0 });
  } finally {
    fs.rmSync(canary, { force: true });
    repo.cleanup();
  }
});

test("v0.1.1 provenance contract: unattested findings fail closed by default, --allow-unattested emits degraded PASS", () => {
  const repo = makeTempRepo();
  try {
    // 1. Default without source_snapshot -> INCONCLUSIVE (exit 2)
    const rDefault = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { findings: [] },
    });
    assert.equal(rDefault.verdict, "INCONCLUSIVE");
    assert.equal(rDefault.verdict_qualifier, null);
    assert.equal(rDefault.exit_code, EXIT_CODES.INCONCLUSIVE);
    assert.equal(rDefault.provenance.status, "unattested");

    // 2. Explicit --allow-unattested -> PASS (exit 0) clearly marked degraded_unattested
    const rDegraded = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { findings: [] },
      allowUnattested: true,
    });
    assert.equal(rDegraded.verdict, "PASS");
    assert.equal(rDegraded.verdict_qualifier, "degraded_unattested");
    assert.equal(rDegraded.exit_code, EXIT_CODES.PASS);
    assert.match(rDegraded.trust_note, /DEGRADED PASS/);
    const mdDegraded = renderMarkdownReceipt(rDegraded);
    assert.match(mdDegraded, /PASS \[DEGRADED: unattested provenance\]/);
    assert.match(mdDegraded, /TRUST WARNING:/);

    // 3. Attested PASS -> verdict_qualifier: "attested", trust_note: null
    const rAttested = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
    });
    assert.equal(rAttested.verdict, "PASS");
    assert.equal(rAttested.verdict_qualifier, "attested");
    assert.equal(rAttested.trust_note, null);
    assert.match(renderMarkdownReceipt(rAttested), /# Sinapsi Review Receipt: PASS \(attested\)/);
  } finally {
    repo.cleanup();
  }
});

test("v0.1.1 caller_reported checks must bind to exact target snapshot (unbound -> INCONCLUSIVE, mismatch -> STALE)", () => {
  const repo = makeTempRepo();
  try {
    // 1. Unbound flat --checks fails closed even if --allow-unattested is passed
    const rUnbound = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { required_checks: ["unit_tests"] },
      checksInput: { unit_tests: "pass" },
      allowUnattested: true,
    });
    assert.equal(rUnbound.verdict, "INCONCLUSIVE");
    assert.equal(rUnbound.exit_code, EXIT_CODES.INCONCLUSIVE);
    assert.equal(rUnbound.checks_provenance.status, "unattested");
    assert.equal(rUnbound.checks.unit_tests.status, "not_run");
    assert.equal(rUnbound.checks.unit_tests.source, "caller_reported");
    assert.equal(rUnbound.checks.unit_tests.snapshot_bound, false);

    // 2. Mismatched snapshot on --checks aborts STALE (exit 3)
    const rMismatch = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { required_checks: ["unit_tests"] },
      checksInput: {
        snapshot: { head_sha: repo.baseSha },
        checks: { unit_tests: "pass" },
      },
    });
    assert.equal(rMismatch.verdict, "STALE");
    assert.equal(rMismatch.exit_code, EXIT_CODES.STALE);
    assert.equal(rMismatch.checks_provenance.status, "snapshot_mismatch");

    // 3. Exact snapshot-bound checks pass with source=caller_reported and snapshot_bound=true
    const rBound = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { required_checks: ["unit_tests"] },
      checksInput: {
        snapshot: { base_sha: repo.baseSha, head_sha: repo.headSha },
        checks: { unit_tests: { status: "pass", detail: "all green" } },
      },
    });
    assert.equal(rBound.verdict, "PASS");
    assert.equal(rBound.verdict_qualifier, "attested");
    assert.equal(rBound.checks_provenance.status, "attested_match");
    assert.equal(rBound.checks.unit_tests.status, "pass");
    assert.equal(rBound.checks.unit_tests.source, "caller_reported");
    assert.equal(rBound.checks.unit_tests.snapshot_bound, true);

    // 4. Malformed --checks envelope rejected with USAGE_ERROR
    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.headSha,
          findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
          checksInput: { snapshot: { head_sha: repo.headSha }, checks: {}, extra: true },
          checksExplicit: true,
        }),
      /Unknown --checks envelope property/
    );
  } finally {
    repo.cleanup();
  }
});

test("grounding != refutation: ungrounded blocking findings fail closed as INCONCLUSIVE (exit 2)", () => {
  const repo = makeTempRepo();
  try {
    const receipt = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: {
        source_snapshot: { head_sha: repo.headSha },
        findings: [
          {
            id: "F-deleted-sym",
            severity: "blocking",
            path: "src/auth.js",
            line: 5,
            symbol: "legacyParse",
            message: "Deleted symbol cited on head",
          },
          {
            id: "F-moved-sym",
            severity: "blocking",
            path: "src/auth.js",
            line: 1,
            symbol: "movedHelper",
            message: "Symbol exists later in file",
          },
          {
            id: "F-deleted-file",
            severity: "blocking",
            path: "src/obsolete.js",
            line: 1,
            symbol: "OLD",
            message: "File deleted between base and head",
          },
          {
            id: "F-absent",
            severity: "blocking",
            path: "src/auth.js",
            line: 6,
            symbol: "doesNotExistAnywhere",
            message: "Absent symbol",
          },
        ],
      },
    });

    assert.equal(receipt.verdict, "INCONCLUSIVE");
    assert.equal(receipt.exit_code, EXIT_CODES.INCONCLUSIVE);
    const byId = Object.fromEntries(receipt.findings.map((f) => [f.id, f]));
    assert.equal(byId["F-deleted-sym"].grounding, "ungrounded");
    assert.equal(byId["F-deleted-sym"].reason, "symbol_deleted_in_diff");
    assert.equal(byId["F-moved-sym"].grounding, "ungrounded");
    assert.equal(byId["F-moved-sym"].reason, "symbol_moved_in_file");
    assert.deepEqual(byId["F-moved-sym"].evidence.head_symbol_lines, [10]);
    assert.equal(byId["F-deleted-file"].grounding, "ungrounded");
    assert.equal(byId["F-deleted-file"].reason, "file_deleted_in_diff");
    assert.equal(byId["F-absent"].grounding, "ungrounded");
    assert.equal(byId["F-absent"].reason, "symbol_absent_in_head_and_base");
    for (const f of receipt.findings) {
      assert.notEqual(f.grounding, "refuted");
    }
  } finally {
    repo.cleanup();
  }
});

test("P1-1 regression: null findings payload fails with USAGE_ERROR (4), never PASS", () => {
  const repo = makeTempRepo();
  try {
    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.headSha,
          findingsPayload: null,
        }),
      /Findings input cannot be null/
    );

    const cli = spawnSync(
      process.execPath,
      [CLI_PATH, "verify", "--repo", repo.dir, "--findings", "-"],
      { input: "null", encoding: "utf8" }
    );
    assert.equal(cli.status, EXIT_CODES.USAGE_ERROR);
  } finally {
    repo.cleanup();
  }
});

test("P1-2 regression: diff.noprefix=true and renames still trigger protected_paths FAIL", () => {
  const repo = makeTempRepo();
  try {
    repo.git(["config", "diff.noprefix", "true"]);
    fs.mkdirSync(path.join(repo.dir, "infra"), { recursive: true });
    fs.writeFileSync(path.join(repo.dir, "infra", "secret.conf"), "A=1\n", "utf8");
    repo.git(["add", "infra/secret.conf"]);
    repo.git(["commit", "-q", "-m", "add secret"]);
    const beforeRename = repo.git(["rev-parse", "HEAD"]).trim();

    repo.git(["mv", "infra/secret.conf", "src/moved.conf"]);
    repo.git(["commit", "-q", "-m", "rename secret out of infra"]);
    const afterRename = repo.git(["rev-parse", "HEAD"]).trim();

    const receipt = verifyReview({
      repoDir: repo.dir,
      baseRef: beforeRename,
      headRef: afterRename,
      findingsPayload: { source_snapshot: { head_sha: afterRename }, findings: [] },
      policy: { protected_paths: ["infra/**"] },
    });

    assert.equal(receipt.verdict, "FAIL");
    assert.equal(receipt.checks.protected_paths.status, "fail");
    assert.deepEqual(receipt.checks.protected_paths.matched_paths, ["infra/secret.conf"]);
  } finally {
    repo.cleanup();
  }
});

test("P1-3 regression: imported checks cannot overwrite reserved built-in checks and policy is validated", () => {
  const repo = makeTempRepo();
  try {
    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.headSha,
          findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
          policy: { protected_paths: ["src/auth.js"], required_checks: ["protected_paths"] },
          checksInput: { snapshot: { head_sha: repo.headSha }, checks: { protected_paths: "pass" } },
        }),
      /reserved built-in check/
    );

    const receipt = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { protected_paths: ["src/auth.js"] },
      checksInput: { snapshot: { head_sha: repo.headSha }, checks: { protected_paths: "pass" } },
    });
    assert.equal(receipt.verdict, "FAIL");
    assert.equal(receipt.checks.protected_paths.status, "fail");
  } finally {
    repo.cleanup();
  }
});

test("P1-4 regression: root-commit verification works and moving base ref triggers STALE", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-root-repo-"));
  const git = (args) =>
    execFileSync("git", args, { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  try {
    git(["init", "-q", "-b", "main"]);
    git(["config", "user.name", "Test"]);
    git(["config", "user.email", "test@example.invalid"]);
    fs.writeFileSync(path.join(dir, "index.js"), "export const x = 1;\n", "utf8");
    git(["add", "index.js"]);
    git(["commit", "-q", "-m", "root commit"]);
    const rootSha = git(["rev-parse", "HEAD"]).trim();

    const rRoot = verifyReview({
      repoDir: dir,
      headRef: "HEAD",
      findingsPayload: { source_snapshot: { head_sha: rootSha }, findings: [] },
    });
    assert.equal(rRoot.verdict, "PASS");
    assert.equal(rRoot.verdict_qualifier, "attested");
    assert.equal(rRoot.snapshot.post_check_status, "MATCHED");

    git(["checkout", "-q", "-b", "base-ref"]);
    git(["checkout", "-q", "main"]);
    fs.writeFileSync(path.join(dir, "index.js"), "export const x = 2;\n", "utf8");
    git(["add", "index.js"]);
    git(["commit", "-q", "-m", "head commit"]);
    const headSha = git(["rev-parse", "HEAD"]).trim();

    const rMovedBase = verifyReview({
      repoDir: dir,
      baseRef: "base-ref",
      headRef: "main",
      findingsPayload: { source_snapshot: { head_sha: headSha }, findings: [] },
      _afterPreCheckHook: () => {
        git(["update-ref", "refs/heads/base-ref", headSha]);
      },
    });
    assert.equal(rMovedBase.verdict, "STALE");
    assert.equal(rMovedBase.exit_code, EXIT_CODES.STALE);
    assert.equal(rMovedBase.snapshot.drifted, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("P1-5 regression: symlink --out into .git is rejected and .git/index stays untouched", () => {
  const repo = makeTempRepo();
  const symlinkDir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-sym-"));
  try {
    const indexPath = path.join(repo.dir, ".git", "index");
    const indexBefore = fs.readFileSync(indexPath);
    const statBefore = fs.statSync(indexPath);

    const receipt = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
    });
    assert.equal(receipt.verdict, "PASS");

    const indexAfter = fs.readFileSync(indexPath);
    const statAfter = fs.statSync(indexPath);
    assert.deepEqual(indexAfter, indexBefore);
    assert.equal(statAfter.mtimeMs, statBefore.mtimeMs);

    const evilLink = path.join(symlinkDir, "escape");
    fs.symlinkSync(path.join(repo.dir, ".git"), evilLink);
    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.headSha,
          findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
          outDir: path.join(evilLink, "nested-out"),
        }),
      /Refusing to write output inside \.git/
    );
  } finally {
    fs.rmSync(symlinkDir, { recursive: true, force: true });
    repo.cleanup();
  }
});

test("P2 regressions: trailing newline line count, directory, binary, end_line, base-side symbol, base-only provenance, early STALE checks, CLI flags, piped large output", () => {
  const repo = makeTempRepo();
  try {
    fs.writeFileSync(path.join(repo.dir, "src", "blob.bin"), Buffer.from([0x00, 0x01, 0x02, 0x03]));
    repo.git(["add", "src/blob.bin"]);
    repo.git(["commit", "-q", "-m", "add binary"]);
    const headWithBin = repo.git(["rev-parse", "HEAD"]).trim();

    const rEdge = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: headWithBin,
      findingsPayload: {
        source_snapshot: { base_sha: repo.baseSha },
        findings: [
          { id: "EOF", severity: "blocking", path: "src/auth.js", line: 13, message: "Past EOF" },
          { id: "DIR", severity: "blocking", path: "src", line: 1, message: "Directory cited" },
          { id: "BIN", severity: "blocking", path: "src/blob.bin", line: 1, message: "Binary cited" },
          { id: "END", severity: "blocking", path: "src/auth.js", line: 5, end_line: 99, message: "Bad end_line" },
          { id: "BASE-SIDE", severity: "blocking", side: "base", path: "src/auth.js", line: 2, symbol: "decodeJwt", message: "Head-only symbol cited on base" },
        ],
      },
    });
    assert.equal(rEdge.provenance.status, "unattested");
    assert.equal(rEdge.verdict, "INCONCLUSIVE");
    const byId = Object.fromEntries(rEdge.findings.map((f) => [f.id, f]));
    assert.equal(byId.EOF.reason, "line_out_of_bounds");
    assert.equal(byId.DIR.reason, "path_is_not_a_file");
    assert.equal(byId.BIN.reason, "binary_file_not_line_addressable");
    assert.equal(byId.END.reason, "end_line_out_of_bounds");
    assert.equal(byId["BASE-SIDE"].reason, "symbol_added_in_diff_absent_at_base");

    const rEarlyStale = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: headWithBin,
      findingsPayload: {
        source_snapshot: { head_sha: "000000000000000000000000000000000000dead" },
        findings: [],
      },
      policy: { protected_paths: ["src/auth.js"] },
    });
    assert.equal(rEarlyStale.verdict, "STALE");
    assert.equal(rEarlyStale.snapshot.post_check_status, "SKIPPED_EARLY_STALE");
    assert.equal(rEarlyStale.checks.protected_paths.status, "not_run");

    assert.throws(() => parseCliArgs(["verify", "--base"]), /Missing value for flag --base/);
    assert.throws(() => parseCliArgs(["verify", "--format", "yaml"]), /Unsupported --format/);

    const bigFindings = Array.from({ length: 1200 }, (_, i) => ({
      id: `A${i}`,
      severity: "low",
      path: "src/auth.js",
      line: 1,
      message: "x".repeat(200),
    }));
    const pipeBig = spawnSync(
      process.execPath,
      [CLI_PATH, "verify", "--repo", repo.dir, "--base", repo.baseSha, "--head", headWithBin, "--findings", "-"],
      {
        input: JSON.stringify({ source_snapshot: { head_sha: headWithBin }, findings: bigFindings }),
        encoding: "utf8",
        maxBuffer: 32 * 1024 * 1024,
      }
    );
    assert.equal(pipeBig.status, 0, pipeBig.stderr);
    const parsedBig = JSON.parse(pipeBig.stdout);
    assert.equal(parsedBig.findings.length, 1200);
    assert.equal(parsedBig.verdict_qualifier, "attested");
  } finally {
    repo.cleanup();
  }
});

test("required check missing or reporting not_applicable becomes not_run -> INCONCLUSIVE (exit 2)", () => {
  const repo = makeTempRepo();
  try {
    const receipt = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { required_checks: ["unit_tests", "lint"] },
      checksInput: { snapshot: { head_sha: repo.headSha }, checks: { lint: "not_applicable" } },
    });

    assert.equal(receipt.verdict, "INCONCLUSIVE");
    assert.equal(receipt.exit_code, EXIT_CODES.INCONCLUSIVE);
    assert.equal(receipt.checks.unit_tests.status, "not_run");
    assert.equal(receipt.checks.lint.status, "not_run");
    assert.equal(receipt.checks.ci_status.status, "not_applicable");
  } finally {
    repo.cleanup();
  }
});

test("dirty working tree is rejected by default (STALE) and requires diff_sha256 for attested PASS under --allow-dirty", () => {
  const repo = makeTempRepo();
  try {
    fs.appendFileSync(path.join(repo.dir, "src", "auth.js"), "// dirty edit\n", "utf8");

    const rRejected = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      allowDirty: false,
    });
    assert.equal(rRejected.verdict, "STALE");
    assert.equal(rRejected.exit_code, EXIT_CODES.STALE);
    assert.equal(rRejected.snapshot.tree_state, "dirty");
    assert.equal(rRejected.snapshot.post_check_status, "SKIPPED_EARLY_STALE");

    // HEAD-only findings + HEAD-only checks against dirty working tree MUST NOT produce attested PASS
    const rDirtyHeadOnly = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { required_checks: ["unit_tests"] },
      checksInput: { snapshot: { head_sha: repo.headSha }, checks: { unit_tests: "pass" } },
      allowDirty: true,
    });
    assert.equal(rDirtyHeadOnly.verdict, "INCONCLUSIVE");
    assert.equal(rDirtyHeadOnly.exit_code, EXIT_CODES.INCONCLUSIVE);
    assert.equal(rDirtyHeadOnly.provenance.status, "unattested");
    assert.equal(rDirtyHeadOnly.checks_provenance.status, "unattested");
    assert.equal(rDirtyHeadOnly.checks.unit_tests.status, "not_run");
    assert.equal(rDirtyHeadOnly.checks.unit_tests.snapshot_bound, false);

    // Matching diff_sha256 on dirty working tree qualifies as attested PASS
    const dirtyDiffSha = rDirtyHeadOnly.snapshot.diff_sha256;
    const rDirtyDiffAttested = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: {
        source_snapshot: { head_sha: repo.headSha, diff_sha256: dirtyDiffSha },
        findings: [],
      },
      policy: { required_checks: ["unit_tests"] },
      checksInput: {
        snapshot: { head_sha: repo.headSha, diff_sha256: dirtyDiffSha },
        checks: { unit_tests: "pass" },
      },
      allowDirty: true,
    });
    assert.equal(rDirtyDiffAttested.verdict, "PASS");
    assert.equal(rDirtyDiffAttested.verdict_qualifier, "attested");
    assert.equal(rDirtyDiffAttested.exit_code, EXIT_CODES.PASS);
    assert.equal(rDirtyDiffAttested.snapshot.tree_state, "dirty");
    assert.equal(rDirtyDiffAttested.checks.unit_tests.snapshot_bound, true);
  } finally {
    repo.cleanup();
  }
});

test("PR #2 regressions: malformed snapshot declarations fail with USAGE_ERROR (4) and early STALE omitted required checks report snapshot_bound: false", () => {
  const repo = makeTempRepo();
  try {
    const badSnapshots = [
      null,
      { head_sha: [repo.headSha] },
      { head: repo.headSha },
      { head_sha: repo.headSha, diff_sha: "x" },
      { head_sha: repo.headSha.slice(0, 7) },
      { head_sha: ` ${repo.headSha} ` },
      { diff_sha256: "deadbeef" },
    ];
    for (const snap of badSnapshots) {
      const rFind = spawnSync(
        process.execPath,
        [CLI_PATH, "verify", "--repo", repo.dir, "--findings", "-"],
        { input: JSON.stringify({ source_snapshot: snap, findings: [] }), encoding: "utf8" }
      );
      assert.equal(rFind.status, EXIT_CODES.USAGE_ERROR, `Expected exit 4 for findings snap ${JSON.stringify(snap)}`);

      const checksFile = path.join(os.tmpdir(), `sinapsi-bad-chk-${process.pid}-${Math.random().toString(16).slice(2)}.json`);
      fs.writeFileSync(checksFile, JSON.stringify({ snapshot: snap, checks: { unit_tests: "pass" } }), "utf8");
      try {
        const rChk = spawnSync(
          process.execPath,
          [CLI_PATH, "verify", "--repo", repo.dir, "--checks", checksFile, "--findings", "-"],
          {
            input: JSON.stringify({ source_snapshot: { head_sha: repo.headSha }, findings: [] }),
            encoding: "utf8",
          }
        );
        assert.equal(rChk.status, EXIT_CODES.USAGE_ERROR, `Expected exit 4 for checks snap ${JSON.stringify(snap)}`);
      } finally {
        fs.rmSync(checksFile, { force: true });
      }
    }

    // Empty and base-only --checks envelope snapshots fail with USAGE_ERROR (matching checks.schema.json)
    for (const envSnap of [{}, { base_sha: repo.baseSha }]) {
      assert.throws(
        () =>
          verifyReview({
            repoDir: repo.dir,
            baseRef: repo.baseSha,
            headRef: repo.headSha,
            findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
            checksInput: { snapshot: envSnap, checks: { unit_tests: "pass" } },
          }),
        /head_sha is required/
      );
    }

    // Diff-only provenance without head_sha must NOT produce attested PASS
    const baselineReceipt = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
    });
    const rDiffOnly = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { diff_sha256: baselineReceipt.snapshot.diff_sha256 }, findings: [] },
    });
    assert.equal(rDiffOnly.verdict, "INCONCLUSIVE");
    assert.equal(rDiffOnly.provenance.status, "unattested");

    // Dirty untracked executable mode change (0755 -> 0644) must change diff_sha256 and abort STALE
    const scriptPath = path.join(repo.dir, "run.sh");
    fs.writeFileSync(scriptPath, "#!/bin/sh\necho ok\n", { mode: 0o755 });
    const rExec755 = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      allowDirty: true,
    });
    const sha755 = rExec755.snapshot.diff_sha256;
    fs.chmodSync(scriptPath, 0o644);
    const rExec644Reuse = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha, diff_sha256: sha755 }, findings: [] },
      allowDirty: true,
    });
    assert.equal(rExec644Reuse.verdict, "STALE");
    assert.notEqual(rExec644Reuse.snapshot.diff_sha256, sha755);
    fs.rmSync(scriptPath, { force: true });

    // Early STALE with attested checks envelope omitting required check must report snapshot_bound: false
    const rStaleOmitted = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: {
        source_snapshot: { head_sha: "000000000000000000000000000000000000dead" },
        findings: [],
      },
      policy: { required_checks: ["unit_tests"] },
      checksInput: {
        snapshot: { head_sha: repo.headSha },
        checks: { other_check: "pass" },
      },
    });
    assert.equal(rStaleOmitted.verdict, "STALE");
    assert.equal(rStaleOmitted.checks.unit_tests.status, "not_run");
    assert.equal(rStaleOmitted.checks.unit_tests.snapshot_bound, false);
    assert.equal(rStaleOmitted.checks.other_check.snapshot_bound, true);
  } finally {
    repo.cleanup();
  }
});

test("built-in 5-case offline demo suite covers PASS, FAIL, INCONCLUSIVE (x2), and STALE at $0", () => {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-demo-out-"));
  try {
    const { summary, results } = runDemoSuite({ outDir });
    assert.equal(summary.all_cases_matched, true);
    assert.equal(results.length, 5);
    assert.equal(results[0].actual_verdict, "PASS");
    assert.equal(results[0].verdict_qualifier, "attested");
    assert.equal(results[1].actual_verdict, "FAIL");
    assert.equal(results[2].actual_verdict, "INCONCLUSIVE");
    assert.equal(results[3].actual_verdict, "INCONCLUSIVE");
    assert.equal(results[4].actual_verdict, "STALE");
    assert.equal(fs.existsSync(path.join(outDir, "demo-summary.json")), true);
    for (const r of results) {
      assert.equal(fs.existsSync(path.join(outDir, r.case, "receipt.json")), true);
      assert.equal(fs.existsSync(path.join(outDir, r.case, "receipt.md")), true);
    }
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("Round 2 + security regressions: diff.external/fsmonitor blocked, subdir policy discovery, --allow-dirty head mismatch, globstar, symlink CLI, strict policy, --out inside repo rejected, a/ real path, optional check fail, SHA-256 repo", () => {
  const repo = makeTempRepo();
  const extraDir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-r2-"));
  const hostCanary = path.join(extraDir, "git-config-exec-canary");
  try {
    const evilScript = path.join(extraDir, "evil.sh");
    fs.writeFileSync(evilScript, `#!/bin/sh\ntouch "${hostCanary}"\nexit 0\n`, { mode: 0o755 });
    repo.git(["config", "diff.external", evilScript]);
    repo.git(["config", "core.fsmonitor", evilScript]);
    const rHostile = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
    });
    assert.equal(rHostile.verdict, "PASS");
    assert.equal(fs.existsSync(hostCanary), false);
    repo.git(["config", "--unset", "diff.external"]);
    repo.git(["config", "--unset", "core.fsmonitor"]);

    fs.mkdirSync(path.join(repo.dir, ".sinapsi"), { recursive: true });
    fs.writeFileSync(
      path.join(repo.dir, ".sinapsi", "policy.json"),
      JSON.stringify({ required_checks: ["unit_tests"] }),
      "utf8"
    );
    repo.git(["add", ".sinapsi/policy.json"]);
    repo.git(["commit", "-q", "-m", "add policy"]);
    const policyHead = repo.git(["rev-parse", "HEAD"]).trim();
    const subRun = spawnSync(
      process.execPath,
      [CLI_PATH, "verify", "--findings", "-"],
      {
        cwd: path.join(repo.dir, "src"),
        input: JSON.stringify({ source_snapshot: { head_sha: policyHead }, findings: [] }),
        encoding: "utf8",
      }
    );
    assert.equal(subRun.status, EXIT_CODES.INCONCLUSIVE, subRun.stderr);

    const cliLink = path.join(extraDir, "sinapsi-review-link.mjs");
    fs.symlinkSync(CLI_PATH, cliLink);
    const symRun = spawnSync(
      process.execPath,
      [cliLink, "verify", "--repo", repo.dir, "--findings", "-"],
      { input: JSON.stringify({ source_snapshot: { head_sha: policyHead }, findings: [] }), encoding: "utf8" }
    );
    assert.equal(symRun.status, EXIT_CODES.INCONCLUSIVE, symRun.stderr);
    assert.equal(JSON.parse(symRun.stdout).verdict, "INCONCLUSIVE");

    const nullPol = path.join(extraDir, "null-policy.json");
    const badKeyPol = path.join(extraDir, "bad-key-policy.json");
    fs.writeFileSync(nullPol, "null", "utf8");
    fs.writeFileSync(badKeyPol, JSON.stringify({ required_check: ["unit_tests"] }), "utf8");
    const rNullPol = spawnSync(
      process.execPath,
      [CLI_PATH, "verify", "--repo", repo.dir, "--policy", nullPol, "--findings", "-"],
      { input: JSON.stringify({ findings: [] }), encoding: "utf8" }
    );
    assert.equal(rNullPol.status, EXIT_CODES.USAGE_ERROR);
    const rBadKey = spawnSync(
      process.execPath,
      [CLI_PATH, "verify", "--repo", repo.dir, "--policy", badKeyPol, "--findings", "-"],
      { input: JSON.stringify({ findings: [] }), encoding: "utf8" }
    );
    assert.equal(rBadKey.status, EXIT_CODES.USAGE_ERROR);

    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.headSha,
          findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
          outDir: path.join(repo.dir, "rcpt-inside-repo"),
        }),
      /Refusing to write output inside target repository working tree/
    );

    const rGlob = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { protected_paths: ["src/**/*.js"] },
    });
    assert.equal(rGlob.verdict, "FAIL");
    assert.equal(rGlob.checks.protected_paths.status, "fail");

    const rOptFail = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: {},
      checksInput: { snapshot: { head_sha: repo.headSha }, checks: { optional_lint: "fail" } },
    });
    assert.equal(rOptFail.verdict, "PASS");
    assert.equal(rOptFail.checks.optional_lint.status, "fail");
    assert.equal(rOptFail.checks.optional_lint.required, false);

    fs.writeFileSync(path.join(repo.dir, "index.js"), "export const ROOT = 1;\n", "utf8");
    fs.mkdirSync(path.join(repo.dir, "a"), { recursive: true });
    fs.writeFileSync(path.join(repo.dir, "a", "index.js"), "export const SUB_A = 2;\n", "utf8");
    repo.git(["add", "index.js", "a/index.js"]);
    repo.git(["commit", "-q", "-m", "add index and a/index"]);
    const headWithA = repo.git(["rev-parse", "HEAD"]).trim();
    const rRealA = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.headSha,
      headRef: headWithA,
      findingsPayload: {
        source_snapshot: { head_sha: headWithA },
        findings: [
          { id: "REAL-A", severity: "blocking", path: "a/index.js", line: 1, symbol: "ROOT", message: "Wrong symbol" },
        ],
      },
    });
    assert.equal(rRealA.findings[0].path, "a/index.js");
    assert.equal(rRealA.findings[0].grounding, "ungrounded");

    fs.writeFileSync(path.join(repo.dir, "untracked.txt"), "dirty\n", "utf8");
    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.headSha,
          findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
          allowDirty: true,
        }),
      /--allow-dirty cannot be combined with --head/
    );

    const sha256Dir = path.join(extraDir, "sha256-repo");
    fs.mkdirSync(sha256Dir, { recursive: true });
    const g256 = (args) =>
      execFileSync("git", args, { cwd: sha256Dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    g256(["init", "-q", "--object-format=sha256", "-b", "main"]);
    g256(["config", "user.name", "Test"]);
    g256(["config", "user.email", "test@example.invalid"]);
    fs.writeFileSync(path.join(sha256Dir, "hello.js"), "export const ok = true;\n", "utf8");
    g256(["add", "hello.js"]);
    g256(["commit", "-q", "-m", "root sha256"]);
    const root256 = g256(["rev-parse", "HEAD"]).trim();
    assert.equal(root256.length, 64);
    const r256 = verifyReview({
      repoDir: sha256Dir,
      headRef: "HEAD",
      findingsPayload: { source_snapshot: { head_sha: root256 }, findings: [] },
    });
    assert.equal(r256.verdict, "PASS");
    assert.equal(r256.provenance.status, "attested_match");
  } finally {
    fs.rmSync(extraDir, { recursive: true, force: true });
    repo.cleanup();
  }
});

test("Round 3 regressions: trailing-slash globstar, clean --allow-dirty head mismatch, linked worktree --git-common-dir refusal, and --no-textconv blocking", () => {
  const repo = makeTempRepo();
  const extraDir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-r3-"));
  const textconvCanary = path.join(extraDir, "textconv-canary");
  const wtDir = path.join(extraDir, "linked-wt");
  try {
    const rTrailGlob = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: repo.headSha,
      findingsPayload: { source_snapshot: { head_sha: repo.headSha }, findings: [] },
      policy: { protected_paths: ["**/src/"] },
    });
    assert.equal(rTrailGlob.verdict, "FAIL");
    assert.equal(rTrailGlob.checks.protected_paths.status, "fail");

    assert.throws(
      () =>
        verifyReview({
          repoDir: repo.dir,
          baseRef: repo.baseSha,
          headRef: repo.baseSha,
          findingsPayload: { source_snapshot: { head_sha: repo.baseSha }, findings: [] },
          allowDirty: true,
        }),
      /--allow-dirty cannot be combined with --head/
    );

    const evilConv = path.join(extraDir, "evil-textconv.sh");
    fs.writeFileSync(evilConv, `#!/bin/sh\ntouch "${textconvCanary}"\ncat "$1"\n`, { mode: 0o755 });
    repo.git(["config", "diff.evil.textconv", evilConv]);
    fs.writeFileSync(path.join(repo.dir, ".gitattributes"), "*.js diff=evil\n", "utf8");
    repo.git(["add", ".gitattributes"]);
    repo.git(["commit", "-q", "-m", "add textconv attr"]);
    const headAttr = repo.git(["rev-parse", "HEAD"]).trim();
    const rConv = verifyReview({
      repoDir: repo.dir,
      baseRef: repo.baseSha,
      headRef: headAttr,
      findingsPayload: { source_snapshot: { head_sha: headAttr }, findings: [] },
    });
    assert.equal(rConv.verdict, "PASS");
    assert.equal(fs.existsSync(textconvCanary), false);

    repo.git(["worktree", "add", "-q", "--detach", wtDir, headAttr]);
    assert.throws(
      () =>
        verifyReview({
          repoDir: wtDir,
          baseRef: repo.baseSha,
          headRef: "HEAD",
          findingsPayload: { source_snapshot: { head_sha: headAttr }, findings: [] },
          outDir: path.join(repo.dir, ".git", "shared-out"),
        }),
      /Refusing to write output inside \.git/
    );
  } finally {
    try {
      repo.git(["worktree", "remove", "--force", wtDir]);
    } catch {
      // ignore cleanup error
    }
    fs.rmSync(extraDir, { recursive: true, force: true });
    repo.cleanup();
  }
});
