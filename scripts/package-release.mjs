#!/usr/bin/env node
/**
 * Build a bit-for-bit reproducible, standalone MIT release package for sinapsi-review v0.1.1.
 * Zero external dependencies. Uses Node >= 20 + GNU tar.
 *
 * Output (inside --out, default ./dist):
 *   sinapsi-review-v0.1.1/
 *     LICENSE
 *     QUICKSTART.md
 *     SHA256SUMS
 *     sinapsi-review.mjs
 *     schema/*.json
 *   sinapsi-review-v0.1.1.tar.gz
 *   SHA256SUMS  (checksum for the tarball)
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

import { VERSION } from "../packages/sinapsi-review/sinapsi-review.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PKG_DIR = path.join(REPO_ROOT, "packages", "sinapsi-review");
const DEFAULT_EPOCH = 1767225600; // 2026-01-01T00:00:00Z

function sha256File(filePath) {
  return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function deterministicGzip(buffer) {
  const gz = gzipSync(buffer, { level: 9 });
  // Normalize gzip header MTIME (bytes 4..7) to 0 and OS (byte 9) to Unix (3)
  gz[4] = 0;
  gz[5] = 0;
  gz[6] = 0;
  gz[7] = 0;
  gz[9] = 3;
  return gz;
}

export function buildRelease(outRoot = path.join(REPO_ROOT, "dist")) {
  const releaseName = `sinapsi-review-v${VERSION}`;
  const stageDir = path.join(outRoot, releaseName);
  const schemaDest = path.join(stageDir, "schema");
  const tarballPath = path.join(outRoot, `${releaseName}.tar.gz`);
  const rawEpoch = process.env.SOURCE_DATE_EPOCH;
  const epoch = rawEpoch && /^\d+$/.test(rawEpoch) ? Number(rawEpoch) : DEFAULT_EPOCH;
  const mtimeDate = new Date(epoch * 1000);

  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(schemaDest, { recursive: true });

  const copyNormalized = (src, dest, mode = 0o644) => {
    fs.copyFileSync(src, dest);
    fs.chmodSync(dest, mode);
    fs.utimesSync(dest, mtimeDate, mtimeDate);
  };

  copyNormalized(path.join(REPO_ROOT, "LICENSE"), path.join(stageDir, "LICENSE"), 0o644);
  copyNormalized(path.join(PKG_DIR, "QUICKSTART.md"), path.join(stageDir, "QUICKSTART.md"), 0o644);
  copyNormalized(
    path.join(PKG_DIR, "sinapsi-review.mjs"),
    path.join(stageDir, "sinapsi-review.mjs"),
    0o755
  );

  for (const name of fs.readdirSync(path.join(PKG_DIR, "schema")).sort()) {
    if (!name.endsWith(".json")) continue;
    copyNormalized(
      path.join(PKG_DIR, "schema", name),
      path.join(schemaDest, name),
      0o644
    );
  }

  const innerSum = `${sha256File(path.join(stageDir, "sinapsi-review.mjs"))}  sinapsi-review.mjs\n`;
  const innerSumPath = path.join(stageDir, "SHA256SUMS");
  fs.writeFileSync(innerSumPath, innerSum, "utf8");
  fs.chmodSync(innerSumPath, 0o644);
  fs.utimesSync(innerSumPath, mtimeDate, mtimeDate);

  fs.chmodSync(schemaDest, 0o755);
  fs.chmodSync(stageDir, 0o755);
  fs.utimesSync(schemaDest, mtimeDate, mtimeDate);
  fs.utimesSync(stageDir, mtimeDate, mtimeDate);

  const tarBytes = execFileSync(
    "tar",
    [
      "--sort=name",
      `--mtime=@${epoch}`,
      "--owner=0",
      "--group=0",
      "--numeric-owner",
      "--format=gnu",
      "-cf",
      "-",
      "-C",
      outRoot,
      releaseName,
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 32 * 1024 * 1024,
    }
  );

  fs.writeFileSync(tarballPath, deterministicGzip(tarBytes));
  fs.chmodSync(tarballPath, 0o644);

  const outerSum = `${sha256File(tarballPath)}  ${releaseName}.tar.gz\n`;
  fs.writeFileSync(path.join(outRoot, "SHA256SUMS"), outerSum, "utf8");

  return {
    releaseName,
    stageDir,
    tarballPath,
    tarballSha256: sha256File(tarballPath),
    bundleSha256: sha256File(path.join(stageDir, "sinapsi-review.mjs")),
  };
}

const thisFile = fs.realpathSync(fileURLToPath(import.meta.url));
if (process.argv[1] && fs.existsSync(process.argv[1]) && fs.realpathSync(process.argv[1]) === thisFile) {
  const outIdx = process.argv.indexOf("--out");
  const outRoot = outIdx >= 0 && process.argv[outIdx + 1]
    ? path.resolve(process.argv[outIdx + 1])
    : path.join(REPO_ROOT, "dist");
  const res = buildRelease(outRoot);
  process.stdout.write(JSON.stringify(res, null, 2) + "\n");
}
