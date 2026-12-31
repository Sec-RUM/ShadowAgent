// Strict TypeScript typecheck (no emit) for src/.
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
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
execFileSync(process.execPath, [tsc, "-p", "tsconfig.json", "--noEmit"], {
  cwd: root,
  stdio: "inherit",
});
