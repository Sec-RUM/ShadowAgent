// Dependency-free lint for the SDK source: bans `any` annotations, type-check
// suppressions, stray console logging and unresolved TODOs.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = join(root, "src");

const rules = [
  { pattern: /:\s*any\b/, message: "avoid `any` annotations; use `unknown` and narrow" },
  { pattern: /\bas\s+any\b/, message: "avoid `as any` casts" },
  { pattern: /@ts-(ignore|nocheck)/, message: "do not suppress type checking" },
  { pattern: /console\.(log|debug)\(/, message: "SDK code must not write to the console" },
  { pattern: /\bTODO\b|\bFIXME\b/, message: "resolve TODOs before committing" },
];

function walk(dir) {
  return readdirSync(dir).flatMap((entry) => {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) return walk(full);
    return full.endsWith(".ts") ? [full] : [];
  });
}

let failures = 0;
for (const file of walk(srcDir)) {
  const lines = readFileSync(file, "utf-8").split(/\r?\n/);
  lines.forEach((line, index) => {
    for (const rule of rules) {
      if (rule.pattern.test(line)) {
        failures += 1;
        console.error(`${relative(root, file)}:${index + 1}: ${rule.message}`);
      }
    }
  });
}

if (failures > 0) {
  console.error(`lint failed: ${failures} problem(s)`);
  process.exit(1);
}
console.log("lint OK");
