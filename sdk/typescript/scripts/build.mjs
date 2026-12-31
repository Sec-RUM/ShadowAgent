// Build the SDK into dual ESM + CJS outputs with .d.ts declarations.
// Resolves `tsc` from the package's own node_modules (npm install) or, for a
// bare checkout without network access, from the repository's frontend
// node_modules.
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const candidates = [
  join(root, "node_modules", "typescript", "bin", "tsc"),
  join(root, "..", "..", "frontend", "node_modules", "typescript", "bin", "tsc"),
];
const tsc = candidates.find((candidate) => existsSync(candidate));
if (!tsc) {
  console.error("typescript not found; run `npm install` in sdk/typescript first");
  process.exit(1);
}

const run = (args) =>
  execFileSync(process.execPath, [tsc, ...args], { cwd: root, stdio: "inherit" });

rmSync(join(root, "dist"), { recursive: true, force: true });

// 1) ESM build + type declarations: dist/esm/index.js and dist/index.d.ts
run([
  "-p",
  "tsconfig.build.json",
  "--outDir",
  "dist/esm",
  "--declaration",
  "--declarationDir",
  "dist",
]);

// 2) CJS build: dist/cjs/index.js -> renamed to dist/index.cjs
run([
  "-p",
  "tsconfig.build.json",
  "--outDir",
  "dist/cjs",
  "--module",
  "CommonJS",
  "--moduleResolution",
  "Node10",
]);

const cjsSource = join(root, "dist", "cjs", "index.js");
const cjsTarget = join(root, "dist", "index.cjs");
if (!existsSync(cjsSource)) {
  console.error("CJS build output missing:", cjsSource);
  process.exit(1);
}
writeFileSync(cjsTarget, readFileSync(cjsSource, "utf-8"), "utf-8");
rmSync(join(root, "dist", "cjs"), { recursive: true, force: true });
mkdirSync(join(root, "dist", "esm"), { recursive: true });

console.log("built dist/esm/index.js, dist/index.cjs, dist/index.d.ts");
