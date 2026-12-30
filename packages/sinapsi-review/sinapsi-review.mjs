#!/usr/bin/env node
/**
 * sinapsi-review v0.1.1
 *
 * A standalone, read-only, fail-closed verification layer for AI code reviews.
 * Zero external dependencies. Runs on Node >= 20 + Git.
 *
 * Contract:
 *  - Grounding != refutation: citation checks produce grounded | ungrounded | unverified.
 *    Never assigns `refuted` from a bad citation alone.
 *  - Fail-closed verdicts (exit codes):
 *      PASS (0)         - snapshot intact, attested provenance (or explicit --allow-unattested
 *                         opt-in marked `degraded_unattested`), required checks pass and are
 *                         bound to the exact target snapshot, zero blocking findings
 *      FAIL (1)         - failed required deterministic/reported check or grounded blocking finding
 *      INCONCLUSIVE (2) - ungrounded/unverified blocking finding, required check not_run/unattested,
 *                         or unattested findings provenance without --allow-unattested
 *      STALE (3)        - snapshot drift (pre/post hash mismatch), dirty tree rejected,
 *                         or imported findings/checks snapshot provenance mismatch
 *      USAGE_ERROR (4)  - invalid CLI flags, malformed JSON/policy/checks, or unsafe output path
 *  - Trust boundaries:
 *      Built for trusted local/CI Git checkouts. Uses GIT_OPTIONAL_LOCKS=0, --no-optional-locks,
 *      core.fsmonitor=false, core.hooksPath=/dev/null, diff.external=, --no-ext-diff, and
 *      --no-textconv on Git calls (custom .gitattributes clean filters in hostile repos remain
 *      outside the threat model). Never executes command fields in findings; citation paths are
 *      passed to Git as data without a shell. Refuses --out inside the target repository, its
 *      .git directory, or its shared --git-common-dir.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const VERSION = "0.1.1";
export const SCHEMA_VERSION = "sinapsi-review/receipt/v0.1.1";

export const EXIT_CODES = Object.freeze({
  PASS: 0,
  FAIL: 1,
  INCONCLUSIVE: 2,
  STALE: 3,
  USAGE_ERROR: 4,
});

const RESERVED_BUILTIN_CHECKS = new Set([
  "working_tree_clean",
  "protected_paths",
]);

const ALLOWED_POLICY_KEYS = new Set([
  "protected_paths",
  "required_checks",
  "blocking_severities",
]);

const ALLOWED_CHECKS_ENVELOPE_KEYS = new Set(["snapshot", "checks"]);

const ALLOWED_SNAPSHOT_KEYS = new Set(["base_sha", "head_sha", "diff_sha256"]);

const DEFAULT_BLOCKING_SEVERITIES = new Set([
  "blocking",
  "blocker",
  "critical",
  "high",
  "error",
  "p0",
  "p1",
]);

const FORBIDDEN_FINDING_CMD_KEYS = [
  "command",
  "cmd",
  "repro_cmd",
  "repro_command",
  "verify_cmd",
  "test_cmd",
  "fix_cmd",
  "script",
  "shell",
  "exec",
  "run",
];

function assertNodeVersion() {
  const major = Number.parseInt(process.versions.node.split(".")[0], 10);
  if (!Number.isFinite(major) || major < 20) {
    throw new Error(`sinapsi-review requires Node >= 20.0.0 (found ${process.versions.node})`);
  }
}

function sha256(bufOrStr) {
  return createHash("sha256").update(bufOrStr).digest("hex");
}

function gitExec(repoDir, args, { allowFail = false, encoding = "utf8" } = {}) {
  try {
    return execFileSync(
      "git",
      [
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        ...args,
      ],
      {
        cwd: repoDir,
        encoding,
        env: { ...process.env, GIT_OPTIONAL_LOCKS: "0", GIT_EXTERNAL_DIFF: "" },
        stdio: ["ignore", "pipe", "pipe"],
        maxBuffer: 64 * 1024 * 1024,
      }
    );
  } catch (err) {
    if (allowFail) return null;
    const stderr = err?.stderr ? String(err.stderr).trim() : err.message;
    throw new Error(`git ${args.join(" ")} failed: ${stderr}`);
  }
}

function getEmptyTreeSha(repoRoot) {
  return gitExec(repoRoot, ["hash-object", "-t", "tree", "/dev/null"]).trim();
}

function isFullCommitSha(s) {
  return typeof s === "string" && /^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(s);
}

function isSha256Hex(s) {
  return typeof s === "string" && /^[0-9a-fA-F]{64}$/.test(s);
}

function shaMatches(declared, actual) {
  if (!declared || !actual) return false;
  return String(declared).toLowerCase() === String(actual).toLowerCase();
}

function normalizeRepoRelPath(rawPath) {
  if (typeof rawPath !== "string") return { ok: false, reason: "missing_path" };
  let p = rawPath.trim().replace(/\\/g, "/");
  if (!p) return { ok: false, reason: "missing_path" };
  while (p.startsWith("./")) p = p.slice(2);
  if (p.startsWith("/") || /^[A-Za-z]:\//.test(p)) {
    return { ok: false, reason: "invalid_or_outside_repo_path", raw: rawPath };
  }
  const normalized = path.posix.normalize(p);
  if (normalized === "." || normalized === ".." || normalized.startsWith("../")) {
    return { ok: false, reason: "invalid_or_outside_repo_path", raw: rawPath };
  }
  return { ok: true, relPath: normalized };
}

function normalizeSeverity(raw, blockingSet) {
  const s = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (!s) return { raw: "unspecified", normalized: "blocking", isBlocking: true };
  if (blockingSet.has(s)) {
    return { raw: s, normalized: "blocking", isBlocking: true };
  }
  return { raw: s, normalized: "advisory", isBlocking: false };
}

function metricCell(value) {
  if (value === undefined || value === null || value === "") {
    return { state: "missing", value: null };
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return value === 0
      ? { state: "zero", value: 0 }
      : { state: "measured", value };
  }
  return { state: "missing", value: null };
}

function splitFileLines(text) {
  if (text.length === 0) return [];
  const lines = text.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

function extractSnapshotRef(obj, contextLabel = "snapshot", { requireHead = false } = {}) {
  if (obj === undefined) {
    if (requireHead) {
      throw new Error(`${contextLabel} is required and must be a JSON object with head_sha`);
    }
    return null;
  }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error(`${contextLabel} must be a JSON object`);
  }
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_SNAPSHOT_KEYS.has(key)) {
      throw new Error(
        `Unknown ${contextLabel} property '${key}'. Allowed properties: base_sha, head_sha, diff_sha256`
      );
    }
  }
  let baseSha = null;
  let headSha = null;
  let diffSha256 = null;
  if (obj.base_sha !== undefined) {
    if (!isFullCommitSha(obj.base_sha)) {
      throw new Error(`${contextLabel}.base_sha must be a full 40- or 64-character hex commit SHA without whitespace`);
    }
    baseSha = obj.base_sha.toLowerCase();
  }
  if (obj.head_sha !== undefined) {
    if (!isFullCommitSha(obj.head_sha)) {
      throw new Error(`${contextLabel}.head_sha must be a full 40- or 64-character hex commit SHA without whitespace`);
    }
    headSha = obj.head_sha.toLowerCase();
  }
  if (obj.diff_sha256 !== undefined) {
    if (!isSha256Hex(obj.diff_sha256)) {
      throw new Error(`${contextLabel}.diff_sha256 must be a 64-character hex SHA-256 digest without whitespace`);
    }
    diffSha256 = obj.diff_sha256.toLowerCase();
  }
  if (requireHead && !headSha) {
    throw new Error(`${contextLabel}.head_sha is required`);
  }
  if (!baseSha && !headSha && !diffSha256) return null;
  return {
    base_sha: baseSha,
    head_sha: headSha,
    diff_sha256: diffSha256,
  };
}

export function validatePolicy(policy, { explicit = false } = {}) {
  if (policy === undefined) return null;
  if (policy === null) {
    if (explicit) {
      throw new Error("Supplied policy JSON cannot be null; expected a JSON object");
    }
    return null;
  }
  if (typeof policy !== "object" || Array.isArray(policy)) {
    throw new Error("Policy must be a JSON object");
  }
  for (const key of Object.keys(policy)) {
    if (!ALLOWED_POLICY_KEYS.has(key)) {
      throw new Error(
        `Unknown policy property '${key}'. Allowed properties: ${[...ALLOWED_POLICY_KEYS].join(", ")}`
      );
    }
  }
  if (policy.protected_paths !== undefined) {
    if (!Array.isArray(policy.protected_paths) || !policy.protected_paths.every((x) => typeof x === "string")) {
      throw new Error("policy.protected_paths must be an array of strings");
    }
  }
  if (policy.required_checks !== undefined) {
    if (!Array.isArray(policy.required_checks) || !policy.required_checks.every((x) => typeof x === "string")) {
      throw new Error("policy.required_checks must be an array of strings");
    }
    for (const name of policy.required_checks) {
      if (RESERVED_BUILTIN_CHECKS.has(name)) {
        throw new Error(
          `policy.required_checks cannot include reserved built-in check '${name}' (computed deterministically by sinapsi-review)`
        );
      }
    }
  }
  if (policy.blocking_severities !== undefined) {
    if (
      !Array.isArray(policy.blocking_severities) ||
      !policy.blocking_severities.every((x) => typeof x === "string")
    ) {
      throw new Error("policy.blocking_severities must be an array of strings");
    }
  }
  return policy;
}

/**
 * Normalize and validate --checks payload.
 * Recommended snapshot-bound envelope:
 *   { "snapshot": { "head_sha": "...", "base_sha"?: "...", "diff_sha256"?: "..." }, "checks": { ... } }
 * Legacy flat map `{ "unit_tests": "pass" }` is accepted only as unattested (snapshot: null)
 * so caller_reported required checks fail closed unless bound to the target snapshot.
 */
export function normalizeChecksInput(checksInput, { explicit = false } = {}) {
  if (checksInput === undefined) return { snapshot: null, checks: {} };
  if (checksInput === null) {
    if (explicit) {
      throw new Error("Supplied --checks JSON cannot be null; expected a JSON object");
    }
    return { snapshot: null, checks: {} };
  }
  if (typeof checksInput !== "object" || Array.isArray(checksInput)) {
    throw new Error("--checks payload must be a JSON object");
  }

  const hasEnvelopeChecks =
    Object.prototype.hasOwnProperty.call(checksInput, "checks") ||
    Object.prototype.hasOwnProperty.call(checksInput, "snapshot");

  if (hasEnvelopeChecks) {
    for (const key of Object.keys(checksInput)) {
      if (!ALLOWED_CHECKS_ENVELOPE_KEYS.has(key)) {
        throw new Error(
          `Unknown --checks envelope property '${key}'. Allowed properties: snapshot, checks`
        );
      }
    }
    if (
      !checksInput.checks ||
      typeof checksInput.checks !== "object" ||
      Array.isArray(checksInput.checks)
    ) {
      throw new Error("--checks envelope must contain a 'checks' JSON object");
    }
    if (
      checksInput.snapshot === undefined ||
      checksInput.snapshot === null ||
      typeof checksInput.snapshot !== "object" ||
      Array.isArray(checksInput.snapshot)
    ) {
      throw new Error("--checks envelope must contain a 'snapshot' JSON object with head_sha");
    }
    return {
      snapshot: extractSnapshotRef(checksInput.snapshot, "--checks snapshot", { requireHead: true }),
      checks: checksInput.checks,
    };
  }

  return { snapshot: null, checks: checksInput };
}

export function resolveSnapshot(repoDir, { baseRef, headRef = "HEAD", allowDirty = false } = {}) {
  const topLevel = gitExec(repoDir, ["rev-parse", "--show-toplevel"]).trim();
  const gitDir = path.resolve(
    topLevel,
    gitExec(topLevel, ["rev-parse", "--git-dir"]).trim()
  );
  const gitCommonDir = path.resolve(
    topLevel,
    gitExec(topLevel, ["rev-parse", "--git-common-dir"]).trim()
  );
  const emptyTreeSha = getEmptyTreeSha(topLevel);
  const headSha = gitExec(topLevel, ["rev-parse", "--verify", `${headRef}^{commit}`]).trim();
  const currentHeadSha = gitExec(topLevel, ["rev-parse", "--verify", "HEAD^{commit}"]).trim();

  if (allowDirty && headSha !== currentHeadSha) {
    throw new Error(
      `--allow-dirty cannot be combined with --head '${headRef}' (${headSha.slice(0, 12)}) when working tree HEAD is ${currentHeadSha.slice(0, 12)}`
    );
  }

  let baseSha;
  if (baseRef) {
    if (String(baseRef).trim().toLowerCase() === emptyTreeSha.toLowerCase()) {
      baseSha = emptyTreeSha;
    } else {
      baseSha = gitExec(topLevel, ["rev-parse", "--verify", `${baseRef}^{commit}`]).trim();
    }
  } else {
    const parent = gitExec(topLevel, ["rev-parse", "--verify", `${headSha}~1^{commit}`], { allowFail: true });
    baseSha = parent ? parent.trim() : emptyTreeSha;
  }

  const porcelain = gitExec(topLevel, ["status", "--porcelain=v1", "-uall"]);
  const treeState = porcelain.trim().length === 0 ? "clean" : "dirty";

  let diffBytes;
  let worktreeSha256 = null;
  if (treeState === "dirty" && allowDirty) {
    const trackedDiff = gitExec(
      topLevel,
      ["-c", "diff.noprefix=false", "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "--binary", baseSha],
      { encoding: "buffer" }
    );
    const untrackedRaw = gitExec(topLevel, ["ls-files", "--others", "--exclude-standard", "-z"]);
    const untrackedPaths = untrackedRaw.split("\0").filter(Boolean).sort();
    const h = createHash("sha256");
    h.update(trackedDiff);
    for (const rel of untrackedPaths) {
      const full = path.join(topLevel, rel);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        h.update(`\0UNTRACKED:120000:${rel}\0`);
        h.update(fs.readlinkSync(full));
      } else if (st.isFile()) {
        const gitMode = (st.mode & 0o111) !== 0 ? "100755" : "100644";
        h.update(`\0UNTRACKED:${gitMode}:${rel}\0`);
        h.update(fs.readFileSync(full));
      } else {
        h.update(`\0UNTRACKED:OTHER:${st.mode & 0o170000}:${rel}\0`);
      }
    }
    diffBytes = trackedDiff;
    worktreeSha256 = h.digest("hex");
  } else {
    diffBytes = gitExec(
      topLevel,
      ["-c", "diff.noprefix=false", "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "--binary", baseSha, headSha],
      { encoding: "buffer" }
    );
  }

  const diffSha256 = worktreeSha256 ?? sha256(diffBytes);

  return {
    repo_root: topLevel,
    git_dir: gitDir,
    git_common_dir: gitCommonDir,
    empty_tree_sha: emptyTreeSha,
    base_sha: baseSha,
    head_sha: headSha,
    diff_sha256: diffSha256,
    tree_state: treeState,
    allow_dirty: Boolean(allowDirty),
    worktree_sha256: worktreeSha256,
  };
}

export function parseDiffData(repoRoot, baseSha, headSha, { allowDirty = false } = {}) {
  const nameStatusArgs = allowDirty
    ? ["-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "--name-status", "-z", baseSha]
    : ["-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "--name-status", "-z", baseSha, headSha];
  const nsRaw = gitExec(repoRoot, nameStatusArgs);
  const tokens = nsRaw.split("\0");

  const files = new Map();
  const changedPathsSet = new Set();

  let i = 0;
  while (i < tokens.length) {
    const statusTok = tokens[i];
    if (!statusTok) {
      i += 1;
      continue;
    }
    const code = statusTok[0];
    if (code === "R" || code === "C") {
      const oldPath = tokens[i + 1];
      const newPath = tokens[i + 2];
      i += 3;
      if (oldPath) changedPathsSet.add(oldPath);
      if (newPath) {
        changedPathsSet.add(newPath);
        files.set(newPath, {
          oldPath: oldPath ?? newPath,
          newPath,
          status: code === "R" ? "renamed" : "copied",
          baseHunks: [],
          headHunks: [],
        });
      }
    } else {
      const filePath = tokens[i + 1];
      i += 2;
      if (filePath) {
        changedPathsSet.add(filePath);
        const statusName =
          code === "A" ? "added" : code === "D" ? "deleted" : "modified";
        files.set(filePath, {
          oldPath: filePath,
          newPath: filePath,
          status: statusName,
          baseHunks: [],
          headHunks: [],
        });
      }
    }
  }

  if (allowDirty) {
    const untrackedRaw = gitExec(repoRoot, ["ls-files", "--others", "--exclude-standard", "-z"]);
    for (const rel of untrackedRaw.split("\0").filter(Boolean)) {
      changedPathsSet.add(rel);
      if (!files.has(rel)) {
        files.set(rel, {
          oldPath: rel,
          newPath: rel,
          status: "untracked",
          baseHunks: [],
          headHunks: [],
        });
      }
    }
  }

  const hunkArgs = allowDirty
    ? ["-c", "diff.noprefix=false", "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "-U0", "--no-color", baseSha]
    : ["-c", "diff.noprefix=false", "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "-U0", "--no-color", baseSha, headSha];
  const hunkRaw = gitExec(repoRoot, hunkArgs);
  let cur = null;

  for (const line of hunkRaw.split("\n")) {
    if (line.startsWith("diff --git ")) {
      const m = /^diff --git a\/(.+) b\/(.+)$/.exec(line);
      if (m) {
        const newPath = m[2];
        cur = files.get(newPath) ?? null;
      } else {
        cur = null;
      }
      continue;
    }
    if (!cur) continue;
    if (line.startsWith("@@ ")) {
      const hm = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (hm) {
        const bStart = Number.parseInt(hm[1], 10);
        const bCount = hm[2] === undefined ? 1 : Number.parseInt(hm[2], 10);
        const hStart = Number.parseInt(hm[3], 10);
        const hCount = hm[4] === undefined ? 1 : Number.parseInt(hm[4], 10);
        if (bCount > 0) {
          cur.baseHunks.push({ start: bStart, end: bStart + bCount - 1 });
        }
        if (hCount > 0) {
          cur.headHunks.push({ start: hStart, end: hStart + hCount - 1 });
        }
      }
    }
  }

  return { files, changedPaths: [...changedPathsSet].sort() };
}

function readSnapshotFile(snapshot, relPath, side) {
  if (side === "head" && snapshot.tree_state === "dirty" && snapshot.allow_dirty) {
    const abs = path.resolve(snapshot.repo_root, relPath);
    const rootWithSep = snapshot.repo_root.endsWith(path.sep)
      ? snapshot.repo_root
      : snapshot.repo_root + path.sep;
    if (!abs.startsWith(rootWithSep)) return { kind: "missing" };
    if (!fs.existsSync(abs)) return { kind: "missing" };
    const realAbs = fs.realpathSync(abs);
    const realRoot = fs.realpathSync(snapshot.repo_root);
    const realRootSep = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
    if (!realAbs.startsWith(realRootSep)) return { kind: "missing" };
    const st = fs.statSync(realAbs);
    if (!st.isFile()) return { kind: "not_a_file" };
    const buf = fs.readFileSync(realAbs);
    if (buf.includes(0)) return { kind: "binary" };
    return { kind: "text", lines: splitFileLines(buf.toString("utf8")), source: "working_tree" };
  }

  const sha = side === "base" ? snapshot.base_sha : snapshot.head_sha;
  if (sha === snapshot.empty_tree_sha) return { kind: "missing" };
  const objType = gitExec(snapshot.repo_root, ["cat-file", "-t", `${sha}:${relPath}`], {
    allowFail: true,
  });
  if (objType === null) return { kind: "missing" };
  if (objType.trim() !== "blob") return { kind: "not_a_file" };

  const buf = gitExec(snapshot.repo_root, ["show", `${sha}:${relPath}`], {
    allowFail: true,
    encoding: "buffer",
  });
  if (buf === null) return { kind: "missing" };
  if (buf.includes(0)) return { kind: "binary" };
  return { kind: "text", lines: splitFileLines(buf.toString("utf8")), source: "git_object" };
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildSymbolRegex(symbol) {
  const cleaned = String(symbol).trim().replace(/\(\s*\)$/, "");
  if (!cleaned) return null;
  const escaped = escapeRegex(cleaned);
  return {
    cleaned,
    re: new RegExp(`(?<![A-Za-z0-9_$])${escaped}(?![A-Za-z0-9_$])`),
  };
}

function findSymbolLines(lines, re) {
  if (!lines || !re) return [];
  const matches = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (re.test(lines[i])) matches.push(i + 1);
  }
  return matches;
}

function lineInHunks(line, endLine, hunks) {
  if (!Array.isArray(hunks) || hunks.length === 0) return false;
  const lo = line;
  const hi = endLine && endLine >= line ? endLine : line;
  return hunks.some((h) => hi >= h.start && lo <= h.end);
}

export function normalizeImportedPayload(rawInput) {
  if (rawInput === null || rawInput === undefined) {
    throw new Error("Findings input cannot be null or undefined; expected a JSON object or JSON array");
  }
  if (Array.isArray(rawInput)) {
    return {
      source_snapshot: null,
      upstream_tool: null,
      upstream_model: null,
      upstream_telemetry: null,
      findings: rawInput,
    };
  }
  if (typeof rawInput !== "object") {
    throw new Error("Findings input must be a JSON object or JSON array");
  }
  const findings = Array.isArray(rawInput.findings)
    ? rawInput.findings
    : Array.isArray(rawInput.issues)
      ? rawInput.issues
      : Array.isArray(rawInput.comments)
        ? rawInput.comments
        : null;
  if (!findings) {
    throw new Error("Findings JSON must contain a 'findings' array (or be a top-level array)");
  }
  return {
    source_snapshot: extractSnapshotRef(rawInput.source_snapshot, "source_snapshot"),
    upstream_tool: typeof rawInput.tool === "string" ? rawInput.tool : null,
    upstream_model: typeof rawInput.model === "string" ? rawInput.model : null,
    upstream_telemetry: rawInput.telemetry && typeof rawInput.telemetry === "object" && !Array.isArray(rawInput.telemetry)
      ? rawInput.telemetry
      : null,
    findings,
  };
}

export function evaluateProvenance(sourceSnapshot, targetSnapshot, label = "Imported findings") {
  if (
    !sourceSnapshot ||
    (!sourceSnapshot.head_sha && !sourceSnapshot.base_sha && !sourceSnapshot.diff_sha256)
  ) {
    return {
      status: "unattested",
      declared: null,
      mismatches: [],
      note: `${label} did not declare a target snapshot; origin on head_sha is unverified.`,
    };
  }

  const mismatches = [];
  if (sourceSnapshot.head_sha && !shaMatches(sourceSnapshot.head_sha, targetSnapshot.head_sha)) {
    mismatches.push({
      field: "head_sha",
      declared: sourceSnapshot.head_sha,
      actual: targetSnapshot.head_sha,
    });
  }
  if (sourceSnapshot.base_sha && !shaMatches(sourceSnapshot.base_sha, targetSnapshot.base_sha)) {
    mismatches.push({
      field: "base_sha",
      declared: sourceSnapshot.base_sha,
      actual: targetSnapshot.base_sha,
    });
  }
  if (
    sourceSnapshot.diff_sha256 &&
    String(sourceSnapshot.diff_sha256).trim().toLowerCase() !==
      targetSnapshot.diff_sha256.toLowerCase()
  ) {
    mismatches.push({
      field: "diff_sha256",
      declared: sourceSnapshot.diff_sha256,
      actual: targetSnapshot.diff_sha256,
    });
  }

  if (mismatches.length > 0) {
    return {
      status: "snapshot_mismatch",
      declared: sourceSnapshot,
      mismatches,
      note: `${label} snapshot does not match target Git snapshot; failing closed as STALE.`,
    };
  }

  if (!sourceSnapshot.head_sha) {
    return {
      status: "unattested",
      declared: sourceSnapshot,
      mismatches: [],
      note: `${label} omitted head_sha; underlying commit identity remains unattested.`,
    };
  }

  if (targetSnapshot.tree_state === "dirty" && !sourceSnapshot.diff_sha256) {
    return {
      status: "unattested",
      declared: sourceSnapshot,
      mismatches: [],
      note: `${label} declared commit SHA(s) only against a dirty working tree without diff_sha256; uncommitted working-tree contents remain unattested.`,
    };
  }

  return {
    status: "attested_match",
    declared: sourceSnapshot,
    mismatches: [],
    note: `${label} declared snapshot matches the verified target snapshot.`,
  };
}

export function groundFinding(rawFinding, index, snapshot, diffFiles, blockingSet) {
  const id = typeof rawFinding?.id === "string" && rawFinding.id.trim()
    ? rawFinding.id.trim()
    : `F${index + 1}`;
  const severity = normalizeSeverity(rawFinding?.severity ?? rawFinding?.priority, blockingSet);
  const message = String(
    rawFinding?.message ?? rawFinding?.description ?? rawFinding?.body ?? rawFinding?.title ?? ""
  ).trim();
  const side = rawFinding?.side === "base" ? "base" : "head";
  const rawPath = rawFinding?.path ?? rawFinding?.file ?? rawFinding?.file_path ?? null;
  const rawLine = rawFinding?.line ?? rawFinding?.start_line ?? rawFinding?.line_number ?? null;
  const rawEndLine = rawFinding?.end_line ?? null;
  const rawSymbol = typeof rawFinding?.symbol === "string" && rawFinding.symbol.trim()
    ? rawFinding.symbol.trim()
    : null;

  const ignoredCmdKeys = FORBIDDEN_FINDING_CMD_KEYS.filter(
    (k) => rawFinding && rawFinding[k] !== undefined && rawFinding[k] !== null && String(rawFinding[k]).trim() !== ""
  );

  const baseRecord = {
    id,
    severity: severity.normalized,
    severity_raw: severity.raw,
    is_blocking: severity.isBlocking,
    side,
    path: typeof rawPath === "string" ? rawPath : null,
    line: Number.isInteger(rawLine) ? rawLine : null,
    end_line: Number.isInteger(rawEndLine) ? rawEndLine : null,
    symbol: rawSymbol,
    message,
    grounding: "unverified",
    reason: null,
    in_diff_hunk: null,
    evidence: {
      embedded_command_ignored: ignoredCmdKeys.length > 0,
      ...(ignoredCmdKeys.length > 0 ? { ignored_command_fields: ignoredCmdKeys } : {}),
    },
  };

  if (rawPath === null || rawPath === undefined || String(rawPath).trim() === "") {
    return {
      ...baseRecord,
      grounding: "unverified",
      reason: "missing_path",
    };
  }

  const pathCheck = normalizeRepoRelPath(String(rawPath));
  if (!pathCheck.ok) {
    return {
      ...baseRecord,
      grounding: "ungrounded",
      reason: pathCheck.reason,
      evidence: {
        ...baseRecord.evidence,
        detail: `Path '${rawPath}' is outside or invalid for the repository root.`,
      },
    };
  }

  let relPath = pathCheck.relPath;
  let headFile = readSnapshotFile(snapshot, relPath, "head");
  let baseFile = readSnapshotFile(snapshot, relPath, "base");

  if (
    headFile.kind === "missing" &&
    baseFile.kind === "missing" &&
    (relPath.startsWith("a/") || relPath.startsWith("b/"))
  ) {
    const stripped = relPath.slice(2);
    const strippedHead = readSnapshotFile(snapshot, stripped, "head");
    const strippedBase = readSnapshotFile(snapshot, stripped, "base");
    if (strippedHead.kind !== "missing" || strippedBase.kind !== "missing") {
      relPath = stripped;
      headFile = strippedHead;
      baseFile = strippedBase;
    }
  }

  baseRecord.path = relPath;
  const diffEntry = diffFiles.get(relPath) ?? null;

  const targetFile = side === "base" ? baseFile : headFile;
  const targetHunks = diffEntry
    ? side === "base"
      ? diffEntry.baseHunks
      : diffEntry.headHunks
    : [];

  if (targetFile.kind === "not_a_file") {
    return {
      ...baseRecord,
      grounding: "ungrounded",
      reason: "path_is_not_a_file",
      evidence: {
        ...baseRecord.evidence,
        detail: `Path '${relPath}' at ${side}_sha is not a regular file (e.g. directory or tree).`,
      },
    };
  }

  if (targetFile.kind === "binary") {
    return {
      ...baseRecord,
      grounding: "ungrounded",
      reason: "binary_file_not_line_addressable",
      evidence: {
        ...baseRecord.evidence,
        detail: `File '${relPath}' at ${side}_sha is binary and cannot be line-grounded.`,
      },
    };
  }

  if (targetFile.kind === "missing") {
    if (side === "head" && baseFile.kind === "text") {
      return {
        ...baseRecord,
        grounding: "ungrounded",
        reason: "file_deleted_in_diff",
        evidence: {
          ...baseRecord.evidence,
          existed_at_base: true,
          base_line_count: baseFile.lines.length,
          detail: `File '${relPath}' existed at base_sha (${baseFile.lines.length} lines) but is absent at head_sha.`,
        },
      };
    }
    return {
      ...baseRecord,
      grounding: "ungrounded",
      reason: side === "base" ? "file_missing_in_base" : "file_missing_in_head_and_base",
      evidence: {
        ...baseRecord.evidence,
        existed_at_base: baseFile.kind === "text",
        existed_at_head: headFile.kind === "text",
        detail: `File '${relPath}' was not found at ${side}_sha.`,
      },
    };
  }

  const targetLines = targetFile.lines;
  const headLines = headFile.kind === "text" ? headFile.lines : null;
  const baseLines = baseFile.kind === "text" ? baseFile.lines : null;

  const parsedLine = typeof rawLine === "number" && Number.isInteger(rawLine)
    ? rawLine
    : typeof rawLine === "string" && /^\d+$/.test(rawLine.trim())
      ? Number.parseInt(rawLine.trim(), 10)
      : null;

  if (parsedLine === null) {
    return {
      ...baseRecord,
      grounding: "unverified",
      reason: "missing_line_number",
      evidence: {
        ...baseRecord.evidence,
        file_line_count: targetLines.length,
        detail: `File '${relPath}' exists (${targetLines.length} lines) but finding omitted a numeric line number.`,
      },
    };
  }

  baseRecord.line = parsedLine;

  if (parsedLine < 1 || parsedLine > targetLines.length) {
    const existedInBase = Boolean(baseLines && parsedLine <= baseLines.length);
    return {
      ...baseRecord,
      grounding: "ungrounded",
      reason: existedInBase ? "line_out_of_bounds_after_diff" : "line_out_of_bounds",
      evidence: {
        ...baseRecord.evidence,
        file_line_count: targetLines.length,
        ...(baseLines ? { base_line_count: baseLines.length } : {}),
        detail: `Line ${parsedLine} is outside '${relPath}' (${targetLines.length} lines at ${side}_sha).`,
      },
    };
  }

  const parsedEndLine =
    rawEndLine === null || rawEndLine === undefined
      ? parsedLine
      : typeof rawEndLine === "number" && Number.isInteger(rawEndLine)
        ? rawEndLine
        : typeof rawEndLine === "string" && /^\d+$/.test(rawEndLine.trim())
          ? Number.parseInt(rawEndLine.trim(), 10)
          : NaN;

  if (!Number.isInteger(parsedEndLine) || parsedEndLine < parsedLine || parsedEndLine > targetLines.length) {
    return {
      ...baseRecord,
      end_line: Number.isInteger(parsedEndLine) ? parsedEndLine : null,
      grounding: "ungrounded",
      reason: "end_line_out_of_bounds",
      evidence: {
        ...baseRecord.evidence,
        file_line_count: targetLines.length,
        detail: `end_line '${rawEndLine}' is invalid or outside '${relPath}' (${targetLines.length} lines at ${side}_sha).`,
      },
    };
  }

  const endLine = parsedEndLine;
  baseRecord.end_line = endLine;

  const inHunk = lineInHunks(parsedLine, endLine, targetHunks);
  baseRecord.in_diff_hunk = inHunk;

  const citedText = targetLines[parsedLine - 1];

  if (rawSymbol) {
    const sym = buildSymbolRegex(rawSymbol);
    if (sym) {
      let exactHit = false;
      for (let ln = parsedLine; ln <= endLine; ln += 1) {
        if (sym.re.test(targetLines[ln - 1])) {
          exactHit = true;
          break;
        }
      }
      if (exactHit) {
        return {
          ...baseRecord,
          grounding: "grounded",
          reason: "exact_line_and_symbol_verified",
          evidence: {
            ...baseRecord.evidence,
            content_source: targetFile.source,
            symbol_match: "exact_line",
            line_text: citedText.trim().slice(0, 140),
            detail: `Verified '${sym.cleaned}' in '${relPath}:${parsedLine}' at ${side}_sha.`,
          },
        };
      }

      const winLo = Math.max(1, parsedLine - 3);
      const winHi = Math.min(targetLines.length, endLine + 3);
      let nearbyLine = null;
      for (let ln = winLo; ln <= winHi; ln += 1) {
        if (sym.re.test(targetLines[ln - 1])) {
          nearbyLine = ln;
          break;
        }
      }
      if (nearbyLine !== null) {
        return {
          ...baseRecord,
          grounding: "grounded",
          reason: "nearby_window_symbol_verified",
          evidence: {
            ...baseRecord.evidence,
            content_source: targetFile.source,
            symbol_match: "nearby_window",
            matched_line: nearbyLine,
            line_text: targetLines[nearbyLine - 1].trim().slice(0, 140),
            detail: `Verified '${sym.cleaned}' near cited line (${relPath}:${nearbyLine}, cited :${parsedLine}).`,
          },
        };
      }

      const headMatches = findSymbolLines(headLines, sym.re);
      const baseMatches = findSymbolLines(baseLines, sym.re);
      const targetMatches = side === "base" ? baseMatches : headMatches;
      const otherMatches = side === "base" ? headMatches : baseMatches;

      if (targetMatches.length > 0) {
        return {
          ...baseRecord,
          grounding: "ungrounded",
          reason: "symbol_moved_in_file",
          evidence: {
            ...baseRecord.evidence,
            head_symbol_lines: headMatches.slice(0, 10),
            base_symbol_lines: baseMatches.slice(0, 10),
            line_text: citedText.trim().slice(0, 140),
            detail: `Symbol '${sym.cleaned}' not near ${relPath}:${parsedLine}, found at ${side} line(s) ${targetMatches.slice(0, 5).join(", ")}. Citation is ungrounded (not refuted).`,
          },
        };
      }

      if (otherMatches.length > 0) {
        const reason =
          side === "head"
            ? "symbol_deleted_in_diff"
            : "symbol_added_in_diff_absent_at_base";
        return {
          ...baseRecord,
          grounding: "ungrounded",
          reason,
          evidence: {
            ...baseRecord.evidence,
            head_symbol_lines: headMatches.slice(0, 10),
            base_symbol_lines: baseMatches.slice(0, 10),
            line_text: citedText.trim().slice(0, 140),
            detail: `Symbol '${sym.cleaned}' is absent at ${side}_sha in '${relPath}' but present at the opposite snapshot line(s) ${otherMatches.slice(0, 5).join(", ")}.`,
          },
        };
      }

      return {
        ...baseRecord,
        grounding: "ungrounded",
        reason: "symbol_absent_in_head_and_base",
        evidence: {
          ...baseRecord.evidence,
          head_symbol_lines: [],
          base_symbol_lines: [],
          line_text: citedText.trim().slice(0, 140),
          detail: `Symbol '${sym.cleaned}' not found in '${relPath}' at head_sha or base_sha. Citation is ungrounded (does not refute underlying claim).`,
        },
      };
    }
  }

  return {
    ...baseRecord,
    grounding: "grounded",
    reason: "file_and_line_verified",
    evidence: {
      ...baseRecord.evidence,
      content_source: targetFile.source,
      line_text: citedText.trim().slice(0, 140),
      detail: `Verified '${relPath}:${parsedLine}' exists at ${side}_sha (no symbol supplied).`,
    },
  };
}

export function pathMatchesPattern(relPath, pattern) {
  let p = String(pattern).trim().replace(/\\/g, "/");
  if (!p) return false;
  if (p.endsWith("/")) {
    p = `${p}**`;
  }
  const escaped = p
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\//g, "__GLOBSTAR_DIR__")
    .replace(/\/\*\*/g, "__GLOBSTAR_TAIL__")
    .replace(/\*\*/g, "__GLOBSTAR_ANY__")
    .replace(/\*/g, "[^/]*")
    .replace(/__GLOBSTAR_DIR__/g, "(?:.*/)?")
    .replace(/__GLOBSTAR_TAIL__/g, "(?:/.*)?")
    .replace(/__GLOBSTAR_ANY__/g, ".*");
  return new RegExp(`^${escaped}$`).test(relPath);
}

function normalizeCheckEntry(raw) {
  if (typeof raw === "string") {
    const s = raw.trim().toLowerCase();
    if (s === "pass" || s === "fail" || s === "not_run" || s === "not_applicable") {
      return { status: s, detail: null };
    }
    return { status: "not_run", detail: `Unrecognized check status '${raw}'` };
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const s = typeof raw.status === "string" ? raw.status.trim().toLowerCase() : "not_run";
    const valid = s === "pass" || s === "fail" || s === "not_run" || s === "not_applicable";
    return {
      status: valid ? s : "not_run",
      detail: typeof raw.detail === "string" ? raw.detail : null,
    };
  }
  return { status: "not_run", detail: "Missing check record" };
}

export function evaluateChecks(
  snapshot,
  changedPaths,
  policy,
  normalizedChecks,
  checksProvenance,
  { skippedDueToEarlyStale = false } = {}
) {
  const checks = {};
  const checksAttested = checksProvenance.status === "attested_match";

  if (snapshot.tree_state === "clean") {
    checks.working_tree_clean = {
      status: "pass",
      required: true,
      source: "sinapsi_deterministic",
      snapshot_bound: true,
      detail: "Working tree is clean.",
    };
  } else if (snapshot.allow_dirty) {
    checks.working_tree_clean = {
      status: "not_applicable",
      required: false,
      source: "sinapsi_deterministic",
      snapshot_bound: true,
      detail: "Explicitly waived via --allow-dirty; dirty working diff hashed pre and post.",
    };
  } else {
    checks.working_tree_clean = {
      status: "fail",
      required: true,
      source: "sinapsi_deterministic",
      snapshot_bound: true,
      detail: "Working tree has uncommitted changes and --allow-dirty was not set.",
    };
  }

  const protectedPatterns = Array.isArray(policy?.protected_paths) ? policy.protected_paths : [];
  if (skippedDueToEarlyStale) {
    checks.protected_paths = {
      status: protectedPatterns.length > 0 ? "not_run" : "not_applicable",
      required: protectedPatterns.length > 0,
      source: "sinapsi_deterministic",
      snapshot_bound: true,
      detail: "Skipped because verification aborted STALE before diff evaluation.",
    };
  } else if (protectedPatterns.length === 0) {
    checks.protected_paths = {
      status: "not_applicable",
      required: false,
      source: "sinapsi_deterministic",
      snapshot_bound: true,
      detail: "No protected_paths declared in policy.",
    };
  } else {
    const hits = changedPaths.filter((rel) =>
      protectedPatterns.some((pat) => pathMatchesPattern(rel, pat))
    );
    checks.protected_paths = hits.length > 0
      ? {
          status: "fail",
          required: true,
          source: "sinapsi_deterministic",
          snapshot_bound: true,
          detail: `Diff touches protected path(s): ${hits.join(", ")}`,
          matched_paths: hits,
        }
      : {
          status: "pass",
          required: true,
          source: "sinapsi_deterministic",
          snapshot_bound: true,
          detail: `None of ${changedPaths.length} changed path(s) match protected_paths.`,
        };
  }

  const requiredNames = Array.isArray(policy?.required_checks) ? policy.required_checks : [];
  const provided = normalizedChecks?.checks ?? {};

  for (const name of requiredNames) {
    if (skippedDueToEarlyStale) {
      checks[name] = {
        status: "not_run",
        required: true,
        source: "caller_reported",
        snapshot_bound: checksAttested && Object.prototype.hasOwnProperty.call(provided, name),
        detail: "Skipped because verification aborted STALE before check evaluation.",
      };
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(provided, name)) {
      const parsed = normalizeCheckEntry(provided[name]);
      if (!checksAttested) {
        // Required caller_reported checks MUST bind to the exact target snapshot
        checks[name] = {
          status: "not_run",
          required: true,
          source: "caller_reported",
          snapshot_bound: false,
          detail: `Caller-reported required check '${name}' lacks a matching target snapshot binding; failing closed as not_run.`,
        };
      } else if (parsed.status === "not_applicable") {
        checks[name] = {
          status: "not_run",
          required: true,
          source: "caller_reported",
          snapshot_bound: true,
          detail: `Required check '${name}' reported not_applicable; treated as not_run (fail-closed).`,
        };
      } else {
        checks[name] = {
          status: parsed.status,
          required: true,
          source: "caller_reported",
          snapshot_bound: true,
          detail: parsed.detail ?? `Caller-reported required check '${name}': ${parsed.status}.`,
        };
      }
    } else {
      checks[name] = {
        status: "not_run",
        required: true,
        source: "caller_reported",
        snapshot_bound: false,
        detail: `Required check '${name}' was not provided in --checks; failing closed as not_run.`,
      };
    }
  }

  for (const [name, val] of Object.entries(provided)) {
    if (RESERVED_BUILTIN_CHECKS.has(name) || Object.prototype.hasOwnProperty.call(checks, name)) {
      continue;
    }
    const parsed = normalizeCheckEntry(val);
    checks[name] = {
      status: skippedDueToEarlyStale ? "not_run" : parsed.status,
      required: false,
      source: "caller_reported",
      snapshot_bound: checksAttested,
      detail: skippedDueToEarlyStale
        ? "Skipped because verification aborted STALE."
        : parsed.detail ?? `Caller-reported optional check '${name}': ${parsed.status}.`,
    };
  }

  if (!Object.prototype.hasOwnProperty.call(checks, "ci_status")) {
    checks.ci_status = {
      status: "not_applicable",
      required: false,
      source: "sinapsi_deterministic",
      snapshot_bound: true,
      detail: "Pure local Git verification; no CI status required or supplied.",
    };
  }

  return checks;
}

export function renderMarkdownReceipt(receipt) {
  const lines = [];
  const headline =
    receipt.verdict === "PASS" && receipt.verdict_qualifier === "degraded_unattested"
      ? "# Sinapsi Review Receipt: PASS [DEGRADED: unattested provenance]"
      : receipt.verdict === "PASS"
        ? "# Sinapsi Review Receipt: PASS (attested)"
        : `# Sinapsi Review Receipt: ${receipt.verdict}`;
  lines.push(headline);
  lines.push("");
  if (receipt.trust_note) {
    lines.push(`> **TRUST WARNING:** ${receipt.trust_note}`);
    lines.push("");
  }
  lines.push(`- **Schema:** \`${receipt.schema_version}\` (tool \`${receipt.tool_version}\`)`);
  lines.push(`- **Verdict:** \`${receipt.verdict}\`${receipt.verdict_qualifier ? ` (\`${receipt.verdict_qualifier}\`)` : ""} (exit code \`${receipt.exit_code}\`)`);
  lines.push(`- **Verified at:** \`${receipt.verified_at}\``);
  lines.push(`- **Snapshot:** \`${receipt.snapshot.base_sha.slice(0, 12)}..${receipt.snapshot.head_sha.slice(0, 12)}\` (\`tree_state: ${receipt.snapshot.tree_state}\`, \`diff_sha256: ${receipt.snapshot.diff_sha256.slice(0, 16)}...\`)`);
  lines.push(`- **Pre/Post Hash Check:** \`${receipt.snapshot.post_check_status}\``);
  lines.push(`- **Findings Provenance:** \`${receipt.provenance.status}\`: ${receipt.provenance.note}`);
  lines.push(`- **Checks Provenance:** \`${receipt.checks_provenance.status}\`: ${receipt.checks_provenance.note}`);
  if (receipt.reason) {
    lines.push(`- **Reason:** ${receipt.reason}`);
  }
  lines.push("");

  lines.push("## Deterministic and Caller-Reported Checks");
  lines.push("");
  lines.push("| Check | Source | Snapshot Bound | Required | Status | Detail |");
  lines.push("|---|---|---|---|---|---|");
  for (const [name, c] of Object.entries(receipt.checks)) {
    lines.push(
      `| \`${name}\` | \`${c.source}\` | ${c.snapshot_bound ? "yes" : "no"} | ${c.required ? "yes" : "no"} | \`${c.status}\` | ${String(c.detail ?? "").replace(/\|/g, "\\|")} |`
    );
  }
  lines.push("");

  lines.push("## Findings Grounding");
  lines.push("");
  if (receipt.findings.length === 0) {
    lines.push("_No findings supplied._");
  } else {
    lines.push("| ID | Severity | Location | Symbol | Grounding | Reason |");
    lines.push("|---|---|---|---|---|---|");
    for (const f of receipt.findings) {
      const loc = f.path ? `\`${f.path}${f.line ? `:${f.line}` : ""}\`` : "_none_";
      const sym = f.symbol ? `\`${f.symbol}\`` : "_none_";
      lines.push(`| \`${f.id}\` | \`${f.severity}\` | ${loc} | ${sym} | \`${f.grounding}\` | \`${f.reason ?? ""}\` |`);
    }
  }
  lines.push("");

  lines.push("## Telemetry (Tri-State: measured | zero | missing)");
  lines.push("");
  lines.push(`- **Verifier (v0.1.1 deterministic):** model_calls=\`${receipt.telemetry.verifier.model_calls.state}:${receipt.telemetry.verifier.model_calls.value}\`, cost_usd=\`${receipt.telemetry.verifier.cost_usd.state}:${receipt.telemetry.verifier.cost_usd.value}\``);
  lines.push(`- **Upstream reviewer:** input_tokens=\`${receipt.telemetry.upstream_reviewer.input_tokens.state}:${receipt.telemetry.upstream_reviewer.input_tokens.value}\`, output_tokens=\`${receipt.telemetry.upstream_reviewer.output_tokens.state}:${receipt.telemetry.upstream_reviewer.output_tokens.value}\`, cost_usd=\`${receipt.telemetry.upstream_reviewer.cost_usd.state}:${receipt.telemetry.upstream_reviewer.cost_usd.value}\``);
  lines.push("");
  lines.push("## Trust Boundary");
  lines.push("");
  lines.push(`- Target repo mutated: \`false\` (designed for trusted local/CI repos; custom \`.gitattributes\` clean filters are outside threat model)`);
  lines.push(`- Finding-embedded commands executed: \`0\` (ignored: \`${receipt.boundary.embedded_commands_ignored}\`)`);
  lines.push(`- Caller-reported checks are self-asserted by the caller (verified only for exact snapshot binding, not re-executed)`);
  lines.push(`- Output directory: \`${receipt.boundary.output_dir ?? "stdout-only (no files written)"}\``);
  lines.push("");
  return lines.join("\n");
}

function resolveRealTargetPath(targetPath) {
  const abs = path.resolve(targetPath);
  const parts = [];
  let cur = abs;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) break;
    parts.unshift(path.basename(cur));
    cur = parent;
  }
  const realExisting = fs.existsSync(cur) ? fs.realpathSync(cur) : cur;
  return path.join(realExisting, ...parts);
}

function assertSafeOutputDir(outDir, repoRoot, gitDir, gitCommonDir) {
  const realOut = resolveRealTargetPath(outDir);
  const realGitDir = fs.realpathSync(gitDir);
  const realGitCommonDir = gitCommonDir ? fs.realpathSync(gitCommonDir) : realGitDir;
  const realRepoRoot = fs.realpathSync(repoRoot);

  if (
    realOut === realGitDir ||
    realOut.startsWith(realGitDir + path.sep) ||
    realOut === realGitCommonDir ||
    realOut.startsWith(realGitCommonDir + path.sep)
  ) {
    throw new Error(`Refusing to write output inside .git directory: ${realOut}`);
  }
  if (realOut === realRepoRoot || realOut.startsWith(realRepoRoot + path.sep)) {
    throw new Error(
      `Refusing to write output inside target repository working tree (${realOut}); choose an --out directory outside ${realRepoRoot}`
    );
  }
  return realOut;
}

export function verifyReview({
  repoDir = ".",
  baseRef,
  headRef = "HEAD",
  findingsPayload,
  policy,
  policyExplicit = false,
  checksInput,
  checksExplicit = false,
  allowDirty = false,
  allowUnattested = false,
  outDir = null,
  _afterPreCheckHook = null,
} = {}) {
  assertNodeVersion();
  const startedAt = new Date().toISOString();

  const validatedPolicy = validatePolicy(policy, { explicit: policyExplicit });
  const normalizedChecks = normalizeChecksInput(checksInput, { explicit: checksExplicit });
  const imported = normalizeImportedPayload(findingsPayload);

  const pre = resolveSnapshot(repoDir, { baseRef, headRef, allowDirty });

  const safeOutDir = outDir
    ? assertSafeOutputDir(outDir, pre.repo_root, pre.git_dir, pre.git_common_dir)
    : null;

  const blockingSet =
    Array.isArray(validatedPolicy?.blocking_severities) && validatedPolicy.blocking_severities.length > 0
      ? new Set(validatedPolicy.blocking_severities.map((s) => String(s).trim().toLowerCase()))
      : DEFAULT_BLOCKING_SEVERITIES;

  const provenance = evaluateProvenance(imported.source_snapshot, pre, "Imported findings");
  const hasProvidedChecks = Object.keys(normalizedChecks.checks).length > 0;
  const checksProvenance = hasProvidedChecks || normalizedChecks.snapshot
    ? evaluateProvenance(normalizedChecks.snapshot, pre, "Caller-reported checks")
    : {
        status: "not_applicable",
        declared: null,
        mismatches: [],
        note: "No caller-reported checks were supplied.",
      };

  if (pre.tree_state === "dirty" && !allowDirty) {
    const checks = evaluateChecks(pre, [], validatedPolicy, normalizedChecks, checksProvenance, {
      skippedDueToEarlyStale: true,
    });
    const receipt = buildReceipt({
      verdict: "STALE",
      verdictQualifier: null,
      trustNote: null,
      reason: "Working tree has uncommitted changes. Commit/clean first or opt in explicitly with --allow-dirty.",
      startedAt,
      pre,
      post: null,
      postCheckStatus: "SKIPPED_EARLY_STALE",
      drifted: false,
      provenance,
      checksProvenance,
      checks,
      findings: [],
      imported,
      safeOutDir,
    });
    writeReceiptIfRequested(receipt, safeOutDir);
    return receipt;
  }

  if (provenance.status === "snapshot_mismatch") {
    const checks = evaluateChecks(pre, [], validatedPolicy, normalizedChecks, checksProvenance, {
      skippedDueToEarlyStale: true,
    });
    const receipt = buildReceipt({
      verdict: "STALE",
      verdictQualifier: null,
      trustNote: null,
      reason: `Imported findings source_snapshot does not match target snapshot (${provenance.mismatches.map((m) => m.field).join(", ")}).`,
      startedAt,
      pre,
      post: null,
      postCheckStatus: "SKIPPED_EARLY_STALE",
      drifted: false,
      provenance,
      checksProvenance,
      checks,
      findings: [],
      imported,
      safeOutDir,
    });
    writeReceiptIfRequested(receipt, safeOutDir);
    return receipt;
  }

  if (checksProvenance.status === "snapshot_mismatch") {
    const checks = evaluateChecks(pre, [], validatedPolicy, normalizedChecks, checksProvenance, {
      skippedDueToEarlyStale: true,
    });
    const receipt = buildReceipt({
      verdict: "STALE",
      verdictQualifier: null,
      trustNote: null,
      reason: `Caller-reported checks snapshot does not match target snapshot (${checksProvenance.mismatches.map((m) => m.field).join(", ")}).`,
      startedAt,
      pre,
      post: null,
      postCheckStatus: "SKIPPED_EARLY_STALE",
      drifted: false,
      provenance,
      checksProvenance,
      checks,
      findings: [],
      imported,
      safeOutDir,
    });
    writeReceiptIfRequested(receipt, safeOutDir);
    return receipt;
  }

  const { files: diffFiles, changedPaths } = parseDiffData(
    pre.repo_root,
    pre.base_sha,
    pre.head_sha,
    { allowDirty: pre.tree_state === "dirty" && allowDirty }
  );

  const groundedFindings = imported.findings.map((f, idx) =>
    groundFinding(f, idx, pre, diffFiles, blockingSet)
  );
  const checks = evaluateChecks(pre, changedPaths, validatedPolicy, normalizedChecks, checksProvenance);

  if (typeof _afterPreCheckHook === "function") {
    _afterPreCheckHook(pre);
  }

  const post = resolveSnapshot(pre.repo_root, {
    baseRef,
    headRef,
    allowDirty,
  });

  const drifted =
    post.base_sha !== pre.base_sha ||
    post.head_sha !== pre.head_sha ||
    post.diff_sha256 !== pre.diff_sha256 ||
    post.tree_state !== pre.tree_state ||
    post.worktree_sha256 !== pre.worktree_sha256;

  let verdict = "PASS";
  let verdictQualifier = "attested";
  let trustNote = null;
  let reason = "All required checks passed on the exact snapshot and no blocking findings remain.";

  if (drifted) {
    verdict = "STALE";
    verdictQualifier = null;
    reason = `Target snapshot changed between pre-check (${pre.base_sha.slice(0, 12)}..${pre.head_sha.slice(0, 12)}) and post-check (${post.base_sha.slice(0, 12)}..${post.head_sha.slice(0, 12)}).`;
  } else {
    const failedRequiredChecks = Object.entries(checks).filter(([, c]) => c.required && c.status === "fail");
    const notRunRequired = Object.entries(checks).filter(([, c]) => c.required && c.status === "not_run");
    const groundedBlocking = groundedFindings.filter((f) => f.is_blocking && f.grounding === "grounded");
    const ungroundedBlocking = groundedFindings.filter(
      (f) => f.is_blocking && (f.grounding === "ungrounded" || f.grounding === "unverified")
    );
    const unattestedFindings = provenance.status === "unattested";

    if (failedRequiredChecks.length > 0 || groundedBlocking.length > 0) {
      verdict = "FAIL";
      verdictQualifier = null;
      const parts = [];
      if (failedRequiredChecks.length > 0) {
        parts.push(`failed required check(s): ${failedRequiredChecks.map(([k]) => k).join(", ")}`);
      }
      if (groundedBlocking.length > 0) {
        parts.push(`${groundedBlocking.length} grounded blocking finding(s)`);
      }
      if (ungroundedBlocking.length > 0) {
        parts.push(`plus ${ungroundedBlocking.length} ungrounded/unverified blocking finding(s)`);
      }
      reason = `Verification failed: ${parts.join("; ")}.`;
    } else if (
      notRunRequired.length > 0 ||
      ungroundedBlocking.length > 0 ||
      (unattestedFindings && !allowUnattested)
    ) {
      verdict = "INCONCLUSIVE";
      verdictQualifier = null;
      const parts = [];
      if (ungroundedBlocking.length > 0) {
        parts.push(`${ungroundedBlocking.length} blocking finding(s) could not be grounded on the snapshot`);
      }
      if (notRunRequired.length > 0) {
        parts.push(`required check(s) not run or unbound to snapshot: ${notRunRequired.map(([k]) => k).join(", ")}`);
      }
      if (unattestedFindings && !allowUnattested) {
        parts.push("imported findings lacked target source_snapshot (pass --allow-unattested to opt into a degraded PASS)");
      }
      reason = `Fail-closed INCONCLUSIVE: ${parts.join("; ")}.`;
    } else if (unattestedFindings && allowUnattested) {
      verdict = "PASS";
      verdictQualifier = "degraded_unattested";
      trustNote =
        "DEGRADED PASS (--allow-unattested): imported findings did not declare a matching source_snapshot. Citations were checked against the target snapshot, but this receipt does not prove the upstream review originally ran on it.";
      reason = "Passed with DEGRADED trust (--allow-unattested): no blocking findings remained, but upstream review provenance is unverified.";
    }
  }

  const receipt = buildReceipt({
    verdict,
    verdictQualifier,
    trustNote,
    reason,
    startedAt,
    pre,
    post,
    postCheckStatus: drifted ? "DRIFTED" : "MATCHED",
    drifted,
    provenance,
    checksProvenance,
    checks,
    findings: groundedFindings,
    imported,
    safeOutDir,
  });

  writeReceiptIfRequested(receipt, safeOutDir);
  return receipt;
}

function buildReceipt({
  verdict,
  verdictQualifier,
  trustNote,
  reason,
  startedAt,
  pre,
  post,
  postCheckStatus,
  drifted,
  provenance,
  checksProvenance,
  checks,
  findings,
  imported,
  safeOutDir,
}) {
  const counts = {
    total: findings.length,
    blocking_total: findings.filter((f) => f.is_blocking).length,
    blocking_grounded: findings.filter((f) => f.is_blocking && f.grounding === "grounded").length,
    blocking_ungrounded: findings.filter((f) => f.is_blocking && f.grounding === "ungrounded").length,
    blocking_unverified: findings.filter((f) => f.is_blocking && f.grounding === "unverified").length,
    advisory_total: findings.filter((f) => !f.is_blocking).length,
  };

  const ignoredCmds = findings.filter((f) => f.evidence?.embedded_command_ignored).length;

  return {
    schema_version: SCHEMA_VERSION,
    tool_version: VERSION,
    verdict,
    verdict_qualifier: verdictQualifier,
    trust_note: trustNote,
    exit_code: EXIT_CODES[verdict],
    reason,
    verified_at: new Date().toISOString(),
    started_at: startedAt,
    snapshot: {
      base_sha: pre.base_sha,
      base_sha_post: post ? post.base_sha : null,
      head_sha: pre.head_sha,
      head_sha_post: post ? post.head_sha : null,
      diff_sha256: pre.diff_sha256,
      diff_sha256_post: post ? post.diff_sha256 : null,
      tree_state: pre.tree_state,
      post_check_status: postCheckStatus,
      drifted,
    },
    provenance,
    checks_provenance: checksProvenance,
    checks,
    summary: counts,
    findings,
    telemetry: {
      verifier: {
        model_calls: { state: "zero", value: 0 },
        input_tokens: { state: "zero", value: 0 },
        output_tokens: { state: "zero", value: 0 },
        cost_usd: { state: "zero", value: 0 },
      },
      upstream_reviewer: {
        tool: imported.upstream_tool,
        model: imported.upstream_model,
        input_tokens: metricCell(imported.upstream_telemetry?.input_tokens),
        output_tokens: metricCell(imported.upstream_telemetry?.output_tokens),
        cost_usd: metricCell(imported.upstream_telemetry?.cost_usd),
      },
    },
    boundary: {
      read_only_target_repo: true,
      trusted_repo_assumption: "Hooks, fsmonitor, external diffs, and textconv are disabled; custom .gitattributes clean filters in untrusted repos are outside threat model.",
      caller_reported_checks_reexecuted: false,
      finding_commands_executed: 0,
      embedded_commands_ignored: ignoredCmds,
      output_dir: safeOutDir,
    },
  };
}

function writeReceiptIfRequested(receipt, safeOutDir) {
  if (!safeOutDir) return;
  fs.mkdirSync(safeOutDir, { recursive: true });
  fs.writeFileSync(path.join(safeOutDir, "receipt.json"), JSON.stringify(receipt, null, 2) + "\n", "utf8");
  fs.writeFileSync(path.join(safeOutDir, "receipt.md"), renderMarkdownReceipt(receipt), "utf8");
}

function initTempGitRepo(dir) {
  const run = (args) => gitExec(dir, args);
  run(["init", "-q", "-b", "main"]);
  run(["config", "user.name", "Sinapsi Demo"]);
  run(["config", "user.email", "demo@example.invalid"]);

  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(dir, "src", "auth.js"),
    [
      "export function verifyToken(token, secret) {",
      "  if (!token) return null;",
      "  return parseLegacyHeader(token, secret);",
      "}",
      "",
      "function parseLegacyHeader(token, secret) {",
      "  return token.length > 0 && Boolean(secret);",
      "}",
      "",
    ].join("\n"),
    "utf8"
  );
  run(["add", "."]);
  run(["commit", "-q", "-m", "base: initial auth module"]);
  const baseSha = run(["rev-parse", "HEAD"]).trim();

  fs.writeFileSync(
    path.join(dir, "src", "auth.js"),
    [
      "export function verifyToken(token, secret) {",
      "  if (!token) return null;",
      "  return decodeJwtHeader(token, secret);",
      "}",
      "",
      "export function decodeJwtHeader(token, secret) {",
      "  const [header] = String(token).split('.');",
      "  if (header === 'none') return true;",
      "  return Boolean(secret);",
      "}",
      "",
    ].join("\n"),
    "utf8"
  );
  run(["add", "."]);
  run(["commit", "-q", "-m", "head: switch to decodeJwtHeader"]);
  const headSha = run(["rev-parse", "HEAD"]).trim();
  const diffSha256 = sha256(
    gitExec(
      dir,
      ["-c", "diff.noprefix=false", "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--no-textconv", "--binary", baseSha, headSha],
      { encoding: "buffer" }
    )
  );

  return { baseSha, headSha, diffSha256 };
}

/**
 * Self-contained 5-case offline ($0, zero model calls) demo suite covering ALL 4 verdicts:
 *   1. Clean attested PASS           -> PASS (exit 0, attested)
 *   2. Grounded blocking finding     -> FAIL (exit 1)
 *   3. Ungrounded blocking finding   -> INCONCLUSIVE (exit 2) (not PASS, not refuted)
 *   4. Required check not run        -> INCONCLUSIVE (exit 2) (not_run, not not_applicable)
 *   5. Stale snapshot provenance     -> STALE (exit 3)
 */
export function runDemoSuite({ outDir = null } = {}) {
  assertNodeVersion();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-review-demo-"));
  try {
    const { baseSha, headSha, diffSha256 } = initTempGitRepo(tmpDir);
    const attestedSnap = { base_sha: baseSha, head_sha: headSha, diff_sha256: diffSha256 };
    const results = [];

    const cases = [
      {
        name: "01-clean-pass",
        title: "Clean attested PASS (attested provenance, snapshot-bound checks pass, advisory finding only)",
        expectedVerdict: "PASS",
        policy: { protected_paths: ["infra/secrets/**"], required_checks: ["unit_tests"] },
        checks: {
          snapshot: attestedSnap,
          checks: { unit_tests: { status: "pass", detail: "14/14 unit tests passed" } },
        },
        findings: {
          tool: "demo-fixture-replay",
          model: "recorded-fixture-v0.1.1",
          source_snapshot: attestedSnap,
          telemetry: { input_tokens: 980, output_tokens: 190 },
          findings: [
            {
              id: "A1",
              severity: "low",
              path: "src/auth.js",
              line: 1,
              symbol: "verifyToken",
              message: "Consider adding a JSDoc comment for verifyToken.",
            },
          ],
        },
      },
      {
        name: "02-grounded-blocking",
        title: "Valid grounded blocking finding (citation verified on head, embedded command ignored)",
        expectedVerdict: "FAIL",
        policy: { protected_paths: ["infra/secrets/**"], required_checks: ["unit_tests"] },
        checks: {
          snapshot: attestedSnap,
          checks: { unit_tests: { status: "pass", detail: "14/14 unit tests passed" } },
        },
        findings: {
          tool: "demo-fixture-replay",
          model: "recorded-fixture-v0.1.1",
          source_snapshot: attestedSnap,
          telemetry: { input_tokens: 1420, output_tokens: 280 },
          findings: [
            {
              id: "F1",
              severity: "blocking",
              path: "src/auth.js",
              line: 8,
              symbol: "decodeJwtHeader",
              message: "Accepting header === 'none' bypasses signature verification.",
              repro_cmd: "echo MUST_NEVER_EXECUTE",
            },
          ],
        },
      },
      {
        name: "03-ungrounded-citation",
        title: "Ungrounded blocking finding (deleted symbol -> INCONCLUSIVE, never PASS or refuted)",
        expectedVerdict: "INCONCLUSIVE",
        policy: { required_checks: ["unit_tests"] },
        checks: {
          snapshot: attestedSnap,
          checks: { unit_tests: "pass" },
        },
        findings: {
          tool: "demo-fixture-replay",
          model: "recorded-fixture-v0.1.1",
          source_snapshot: attestedSnap,
          findings: [
            {
              id: "F2",
              severity: "blocking",
              path: "src/auth.js",
              line: 6,
              symbol: "parseLegacyHeader",
              message: "parseLegacyHeader fails to enforce HMAC comparison.",
            },
          ],
        },
      },
      {
        name: "04-required-check-not-run",
        title: "Required check not run (not_run fails closed, never not_applicable)",
        expectedVerdict: "INCONCLUSIVE",
        policy: { required_checks: ["unit_tests", "security_scan"] },
        checks: {
          snapshot: attestedSnap,
          checks: { unit_tests: "pass" },
        },
        findings: {
          tool: "demo-fixture-replay",
          source_snapshot: attestedSnap,
          findings: [],
        },
      },
      {
        name: "05-stale-snapshot",
        title: "Stale snapshot (imported provenance mismatches head_sha -> STALE)",
        expectedVerdict: "STALE",
        policy: {},
        checks: undefined,
        findings: {
          tool: "demo-fixture-replay",
          source_snapshot: {
            base_sha: baseSha,
            head_sha: "000000000000000000000000000000000000dead",
          },
          findings: [],
        },
      },
    ];

    for (const c of cases) {
      const caseOut = outDir ? path.join(outDir, c.name) : null;
      const receipt = verifyReview({
        repoDir: tmpDir,
        baseRef: baseSha,
        headRef: headSha,
        findingsPayload: c.findings,
        policy: c.policy,
        checksInput: c.checks,
        outDir: caseOut,
      });
      results.push({
        case: c.name,
        title: c.title,
        expected_verdict: c.expectedVerdict,
        actual_verdict: receipt.verdict,
        verdict_qualifier: receipt.verdict_qualifier,
        exit_code: receipt.exit_code,
        matched_expectation: receipt.verdict === c.expectedVerdict,
        receipt,
      });
    }

    const summary = {
      schema_version: "sinapsi-review/demo-suite/v0.1.1",
      tool_version: VERSION,
      mode: "offline_fixture_replay_zero_model_calls",
      all_cases_matched: results.every((r) => r.matched_expectation),
      cases: results.map((r) => ({
        case: r.case,
        title: r.title,
        expected_verdict: r.expected_verdict,
        actual_verdict: r.actual_verdict,
        verdict_qualifier: r.verdict_qualifier,
        exit_code: r.exit_code,
        provenance: r.receipt.provenance.status,
        checks_provenance: r.receipt.checks_provenance.status,
        embedded_commands_ignored: r.receipt.boundary.embedded_commands_ignored,
        matched_expectation: r.matched_expectation,
      })),
    };

    if (outDir) {
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(
        path.join(outDir, "demo-summary.json"),
        JSON.stringify(summary, null, 2) + "\n",
        "utf8"
      );
    }

    return { summary, results };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function readJsonArg(filePath) {
  if (filePath === "-") {
    const raw = fs.readFileSync(0, "utf8");
    return JSON.parse(raw);
  }
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function requireNextValue(argv, index, flagName) {
  const next = argv[index + 1];
  if (next === undefined || (next.startsWith("-") && next !== "-")) {
    throw new Error(`Missing value for flag ${flagName}`);
  }
  return next;
}

export function parseCliArgs(argv) {
  const opts = {
    command: null,
    repo: ".",
    base: null,
    head: "HEAD",
    findings: null,
    policy: null,
    checks: null,
    out: null,
    format: "json",
    allowDirty: false,
    allowUnattested: false,
    demo: false,
    help: false,
    version: false,
  };

  let i = 0;
  while (i < argv.length) {
    const a = argv[i];
    if (a === "-h" || a === "--help") {
      opts.help = true;
    } else if (a === "-v" || a === "--version") {
      opts.version = true;
    } else if (a === "--demo") {
      opts.demo = true;
    } else if (a === "--allow-dirty") {
      opts.allowDirty = true;
    } else if (a === "--allow-unattested") {
      opts.allowUnattested = true;
    } else if (a === "--repo") {
      opts.repo = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--base") {
      opts.base = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--head") {
      opts.head = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--findings") {
      opts.findings = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--policy") {
      opts.policy = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--checks") {
      opts.checks = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--out") {
      opts.out = requireNextValue(argv, i, a);
      i += 1;
    } else if (a === "--format") {
      const fmt = requireNextValue(argv, i, a);
      if (fmt !== "json" && fmt !== "md") {
        throw new Error(`Unsupported --format '${fmt}'. Expected 'json' or 'md'.`);
      }
      opts.format = fmt;
      i += 1;
    } else if (!a.startsWith("-") && !opts.command) {
      opts.command = a;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
    i += 1;
  }
  return opts;
}

function usageText() {
  return [
    `sinapsi-review ${VERSION}: Read-only, fail-closed verification layer for AI code reviews`,
    "",
    "Usage:",
    "  node sinapsi-review.mjs verify --demo [--out <dir>]",
    "  node sinapsi-review.mjs verify --findings <file|-> [--repo <dir>] [--base <ref>] [--head <ref>]",
    "                                 [--policy <file>] [--checks <file>] [--out <dir>] [--format json|md]",
    "                                 [--allow-dirty] [--allow-unattested]",
    "  node sinapsi-review.mjs --version | --help",
    "",
    "Exit codes:",
    "  0  PASS          Snapshot intact, required checks pass (snapshot-bound), zero blocking findings",
    "                   (verdict_qualifier='attested', or 'degraded_unattested' with --allow-unattested)",
    "  1  FAIL          Required check failed or grounded blocking finding present",
    "  2  INCONCLUSIVE  Ungrounded/unverified blocking finding, required check not_run/unbound,",
    "                   or unattested findings provenance without --allow-unattested",
    "  3  STALE         Snapshot drift (pre/post hash mismatch), dirty tree rejected, or snapshot mismatch",
    "  4  USAGE_ERROR   Invalid CLI invocation, malformed policy/input, or unsafe --out path",
    "",
  ].join("\n");
}

function main() {
  try {
    assertNodeVersion();
    const opts = parseCliArgs(process.argv.slice(2));

    if (opts.version) {
      process.stdout.write(`sinapsi-review ${VERSION}\n`);
      process.exitCode = 0;
      return;
    }
    if (opts.help || !opts.command) {
      process.stdout.write(usageText());
      process.exitCode = opts.help ? 0 : EXIT_CODES.USAGE_ERROR;
      return;
    }
    if (opts.command !== "verify") {
      throw new Error(`Unsupported command '${opts.command}'. v0.1.1 implements 'verify' only.`);
    }

    if (opts.demo) {
      const { summary } = runDemoSuite({ outDir: opts.out });
      process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
      process.exitCode = summary.all_cases_matched ? 0 : 1;
      return;
    }

    if (!opts.findings) {
      throw new Error("Missing --findings <file|-> (or pass --demo for the 5-case offline fixture suite).");
    }

    const findingsPayload = readJsonArg(opts.findings);
    const repoTopLevel = gitExec(opts.repo, ["rev-parse", "--show-toplevel"]).trim();
    const defaultPolicyPath = path.join(repoTopLevel, ".sinapsi", "policy.json");
    const policyExplicit = Boolean(opts.policy) || fs.existsSync(defaultPolicyPath);
    const policyPath = opts.policy ?? (fs.existsSync(defaultPolicyPath) ? defaultPolicyPath : undefined);
    const policy = policyPath ? readJsonArg(policyPath) : undefined;
    const checksExplicit = Boolean(opts.checks);
    const checksInput = opts.checks ? readJsonArg(opts.checks) : undefined;

    const receipt = verifyReview({
      repoDir: opts.repo,
      baseRef: opts.base,
      headRef: opts.head,
      findingsPayload,
      policy,
      policyExplicit,
      checksInput,
      checksExplicit,
      allowDirty: opts.allowDirty,
      allowUnattested: opts.allowUnattested,
      outDir: opts.out,
    });

    if (opts.format === "md") {
      process.stdout.write(renderMarkdownReceipt(receipt));
    } else {
      process.stdout.write(JSON.stringify(receipt, null, 2) + "\n");
    }
    process.exitCode = receipt.exit_code;
  } catch (err) {
    process.stderr.write(`sinapsi-review error: ${err.message}\n`);
    process.exitCode = EXIT_CODES.USAGE_ERROR;
  }
}

const thisFile = fs.realpathSync(fileURLToPath(import.meta.url));
if (process.argv[1] && fs.existsSync(process.argv[1]) && fs.realpathSync(process.argv[1]) === thisFile) {
  main();
}
