import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const cli = join(import.meta.dir, "../src/cli.ts");
let root = "";
const run = (...args: string[]) => {
  const p = Bun.spawnSync(["bun", cli, "scan", ...args]);
  return { code: p.exitCode, out: p.stdout.toString() };
};

beforeAll(() => { root = mkdtempSync(join(tmpdir(), "vibe-shield-cli-")); });
afterAll(() => rmSync(root, { recursive: true, force: true }));

test("a missing path is an error, never a pass", () => {
  const { code, out } = run(join(root, "typo"));
  expect(code).toBe(2);
  expect(out).toContain("Path not found");
  expect(JSON.parse(run(join(root, "typo"), "--json").out).error).toContain("Path not found");
});

test("a folder without supported files is not a pass", () => {
  writeFileSync(join(root, "notes.txt"), "x");
  const { code, out } = run(root);
  expect(code).toBe(2);
  expect(out).toContain("NOTHING CHECKED");
  expect(run(root, "--json").code).toBe(2);
});

test("a clean project passes and says how many files were checked", () => {
  writeFileSync(join(root, "a.ts"), "export const a = 1;\n");
  const { code, out } = run(root);
  expect(code).toBe(0);
  expect(out).toContain("Checked 1 file.");
});

test("an issue still exits with 1", () => {
  writeFileSync(join(root, "b.ts"), "eval(req.body.code)\n");
  expect(run(root).code).toBe(1);
  expect(JSON.parse(run(root, "--json").out).summary.filesScanned).toBe(2);
});

test("an unreadable file is reported", () => {
  const secret = join(root, "c.ts");
  writeFileSync(secret, "x");
  chmodSync(secret, 0);
  if (process.getuid?.() !== 0) expect(run(root).out).toContain("Could not read");
});
