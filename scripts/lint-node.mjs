#!/usr/bin/env node
/** Syntax-check the Node CLIs, tests, and this lint helper. */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const files = [
  ...fs.readdirSync(path.join(root, "cli")).filter((name) => name.endsWith(".mjs")).map((name) => path.join("cli", name)),
  ...fs.readdirSync(path.join(root, "tests")).filter((name) => name.endsWith(".mjs")).map((name) => path.join("tests", name)),
  path.join("scripts", "lint-node.mjs"),
];

let failed = 0;
for (const rel of files) {
  const result = spawnSync(process.execPath, ["--check", path.join(root, rel)], { encoding: "utf8" });
  if (result.status !== 0) {
    failed += 1;
    process.stderr.write(result.stderr || `${rel}: syntax check failed\n`);
  } else {
    process.stdout.write(`${rel}: ok\n`);
  }
}

if (failed) {
  process.stderr.write(`Node lint failed for ${failed} file(s).\n`);
  process.exit(1);
}
process.stdout.write("Node lint passed.\n");
