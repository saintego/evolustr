#!/usr/bin/env node
// Sets one version on all five @evolustr packages, their cross-references and
// the notes demo, so they always release together (docs/releasing.md).
//
//   node tools/set-version.mjs 0.2.0
//   node tools/set-version.mjs 0.2.0-beta.1
//
// Then refresh the lockfile with npm 11: npx -y npm@11 install
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PACKAGES = ["core", "client", "signer", "react", "rn"];
const SEMVER = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;

const version = process.argv[2];
if (!version || !SEMVER.test(version)) {
  console.error("Usage: node tools/set-version.mjs <version>   (e.g. 0.2.0 or 0.2.0-beta.1)");
  process.exit(1);
}

const files = [...PACKAGES.map((p) => `packages/${p}/package.json`), "examples/notes/package.json"];
const current = JSON.parse(readFileSync(path.join(root, "packages/core/package.json"), "utf8")).version;

for (const file of files) {
  const full = path.join(root, file);
  const pkg = JSON.parse(readFileSync(full, "utf8"));
  if (file.startsWith("packages/")) pkg.version = version;
  for (const field of ["dependencies", "devDependencies", "peerDependencies"]) {
    for (const name of Object.keys(pkg[field] ?? {})) {
      // Exact versions: the packages are released together.
      if (name.startsWith("@evolustr/")) pkg[field][name] = version;
    }
  }
  writeFileSync(full, JSON.stringify(pkg, null, 2) + "\n");
}

console.log(`@evolustr/* ${current} -> ${version} in ${files.length} package.json files.`);
console.log("Next: npx -y npm@11 install   (refreshes package-lock.json)");
