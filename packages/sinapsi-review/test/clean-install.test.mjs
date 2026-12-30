import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { buildRelease } from "../../../scripts/package-release.mjs";

test("Proof A: reproducible v0.1.1 tarball build, SHA-256 verify, isolated HOME unpack, 5-case demo (incl PASS), attested vs degraded PASS, zero HOME edits, exact uninstall", async () => {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "sinapsi-clean-profile-"));
  const distDir = path.join(sandbox, "dist");
  const distDir2 = path.join(sandbox, "dist2");
  const fakeHome = path.join(sandbox, "home");
  const unpackRoot = path.join(sandbox, "unpack");
  const targetRepo = path.join(sandbox, "sample-project");

  try {
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(unpackRoot, { recursive: true });

    // 1. Build reproducible release tarball twice across a >1s boundary and assert byte-identical output
    const rel = buildRelease(distDir);
    await new Promise((r) => setTimeout(r, 1200));
    const rel2 = buildRelease(distDir2);
    assert.equal(rel.tarballSha256, rel2.tarballSha256);
    assert.equal(
      Buffer.compare(fs.readFileSync(rel.tarballPath), fs.readFileSync(rel2.tarballPath)),
      0
    );
    execFileSync("sha256sum", ["-c", "SHA256SUMS"], { cwd: distDir, stdio: "pipe" });

    // 2. Unpack as an external engineer into a clean directory
    execFileSync("tar", ["-xzf", rel.tarballPath, "-C", unpackRoot], { stdio: "pipe" });
    const installDir = path.join(unpackRoot, rel.releaseName);
    const installedBundle = path.join(installDir, "sinapsi-review.mjs");
    execFileSync("sha256sum", ["-c", "SHA256SUMS"], { cwd: installDir, stdio: "pipe" });
    assert.equal(fs.existsSync(path.join(installDir, "LICENSE")), true);
    assert.equal(fs.existsSync(path.join(installDir, "QUICKSTART.md")), true);

    const cleanEnv = {
      ...process.env,
      HOME: fakeHome,
      XDG_CONFIG_HOME: path.join(fakeHome, ".config"),
      XDG_CACHE_HOME: path.join(fakeHome, ".cache"),
    };

    // 3. Check --version
    const ver = spawnSync(process.execPath, [installedBundle, "--version"], {
      cwd: installDir,
      env: cleanEnv,
      encoding: "utf8",
    });
    assert.equal(ver.status, 0);
    assert.match(ver.stdout, /^sinapsi-review 0\.1\.1/);

    // 4. Run $0 5-case offline demo (PASS, FAIL, INCONCLUSIVE x2, STALE)
    const outDir = path.join(installDir, "demo-out");
    const demo = spawnSync(
      process.execPath,
      [installedBundle, "verify", "--demo", "--out", outDir],
      { cwd: installDir, env: cleanEnv, encoding: "utf8" }
    );
    assert.equal(demo.status, 0, demo.stderr);
    const parsedSummary = JSON.parse(demo.stdout);
    assert.equal(parsedSummary.all_cases_matched, true);
    assert.equal(parsedSummary.cases.length, 5);
    assert.equal(parsedSummary.cases[0].actual_verdict, "PASS");
    assert.equal(parsedSummary.cases[0].verdict_qualifier, "attested");

    // 5. Verify against a separate real Git repo via stdin (attested PASS vs unattested default vs --allow-unattested degraded PASS)
    fs.mkdirSync(targetRepo, { recursive: true });
    const git = (args) =>
      execFileSync("git", args, {
        cwd: targetRepo,
        env: cleanEnv,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
    git(["init", "-q", "-b", "main"]);
    git(["config", "user.name", "External Engineer"]);
    git(["config", "user.email", "eng@example.invalid"]);
    fs.writeFileSync(path.join(targetRepo, "app.js"), "export const v = 1;\n", "utf8");
    git(["add", "app.js"]);
    git(["commit", "-q", "-m", "init"]);
    fs.writeFileSync(path.join(targetRepo, "app.js"), "export const v = 2;\n", "utf8");
    git(["add", "app.js"]);
    git(["commit", "-q", "-m", "bump v"]);
    const headSha = git(["rev-parse", "HEAD"]).trim();

    // Unattested without flag -> INCONCLUSIVE (exit 2)
    const rUnattDefault = spawnSync(
      process.execPath,
      [installedBundle, "verify", "--repo", targetRepo, "--findings", "-"],
      { cwd: installDir, env: cleanEnv, input: JSON.stringify({ findings: [] }), encoding: "utf8" }
    );
    assert.equal(rUnattDefault.status, 2, rUnattDefault.stderr);
    assert.equal(JSON.parse(rUnattDefault.stdout).verdict, "INCONCLUSIVE");

    // Unattested with --allow-unattested -> degraded PASS (exit 0)
    const rDegraded = spawnSync(
      process.execPath,
      [installedBundle, "verify", "--repo", targetRepo, "--allow-unattested", "--findings", "-"],
      { cwd: installDir, env: cleanEnv, input: JSON.stringify({ findings: [] }), encoding: "utf8" }
    );
    assert.equal(rDegraded.status, 0, rDegraded.stderr);
    const degradedParsed = JSON.parse(rDegraded.stdout);
    assert.equal(degradedParsed.verdict, "PASS");
    assert.equal(degradedParsed.verdict_qualifier, "degraded_unattested");

    // Attested PASS -> exit 0, verdict_qualifier: "attested"
    const rAttested = spawnSync(
      process.execPath,
      [installedBundle, "verify", "--repo", targetRepo, "--findings", "-"],
      {
        cwd: installDir,
        env: cleanEnv,
        input: JSON.stringify({ source_snapshot: { head_sha: headSha }, findings: [] }),
        encoding: "utf8",
      }
    );
    assert.equal(rAttested.status, 0, rAttested.stderr);
    assert.equal(JSON.parse(rAttested.stdout).verdict_qualifier, "attested");
    assert.equal(git(["status", "--porcelain"]).trim(), "");

    // 6. Zero files created in isolated $HOME
    assert.deepEqual(fs.readdirSync(fakeHome), []);

    // 7. Exact directory uninstall leaves zero residue
    fs.rmSync(installDir, { recursive: true, force: true });
    assert.equal(fs.existsSync(installDir), false);
    assert.deepEqual(fs.readdirSync(fakeHome), []);
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
  }
});
