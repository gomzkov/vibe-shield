import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { scanFiles } from "../src/scanner";

// Fake keys are assembled at run time, so no key-shaped text is stored in the repo.
const r=(n:number,c="aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0z")=>Array.from({length:n},(_,i)=>c[(i*7)%c.length]).join("");
const bad:Record<string,string>={
 openaiOld:`const k = "${"sk-"+r(48)}"`, openaiProject:`const k = "${"sk-"+"proj-"+r(60)+"_"+r(40)+"-"+r(20)}"`,
 anthropic:`const k = "${"sk-"+"ant-api03-"+r(60)+"_"+r(32)}"`, openrouter:`const k = "${"sk-"+"or-v1-"+r(64,"0a1b2c3d4e5f6789")}"`,
 google:`const k = "${"AI"+"za"+r(35)}"`, huggingface:`const k = "${"hf"+"_"+r(34)}"`, githubOauth:`const k = "${"gho"+"_"+r(36)}"`,
 supabaseSecret:`const k = "${"sb_"+"secret_"+r(31)}"`, stripe:`const k = "${"sk_"+"live_"+r(30)}"`,
 sqlTemplate:'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)', cmd:'exec(`convert ${req.query.f}`)',
 evalReturn:'function f(req){ return eval(req.body.code) }', evalBare:'eval(req.body.code)',
 innerHTML:'el.innerHTML = userInput', md5:'createHash("md5")', cors:'app.use(cors({origin:"*"}))', tls:'x({rejectUnauthorized:false})',
};
const good:Record<string,string>={
 env:'const apiKey = process.env.OPENAI_API_KEY', placeholder:'const apiKey = "your-api-key-here"', cssClass:'const c = "sk-button-primary-large-rounded-with-a-very-long-class-name-here"',
 paramSql:'db.query("SELECT * FROM users WHERE id = $1",[id])', regexExec:'const m = /a(b)/.exec(text)', label:'const passwordLabel = "Password"', field:'<input type="password" name="password" />',
 pubKey:`const k = "${"sb_"+"publishable_"+r(31)}"`, comment:'// never call eval(data) here',
};

function scan(code: string) {
  const dir = mkdtempSync(join(tmpdir(), "vibe-shield-"));
  try {
    writeFileSync(join(dir, "a.ts"), code + "\n");
    return scanFiles(dir).issues;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

for (const [name, code] of Object.entries(bad))
  test(`catches ${name}`, () => { expect(scan(code).length).toBeGreaterThan(0); });

for (const [name, code] of Object.entries(good))
  test(`ignores ${name}`, () => { expect(scan(code)).toEqual([]); });

test("never prints the secret it found", () => {
  for (const name of ["openaiProject", "anthropic", "google", "stripe"] as const) {
    const value = bad[name]!.match(/"(.+)"/)![1]!;
    const [issue] = scan(bad[name]!);
    expect(issue!.match).toContain("***");
    expect(issue!.match).not.toContain(value.slice(0, 12));
  }
  expect(scan('const password = "hunter2hunter2"')[0]!.match).not.toContain("hunter2");
});

test("finds keys in config and other languages, with or without quotes", () => {
  const dir = mkdtempSync(join(tmpdir(), "vibe-shield-keys-"));
  const gh = "gho" + "_" + r(36), stripe = "sk_" + "live_" + r(30), google = "AI" + "za" + r(35);
  const files: Record<string, [string, number]> = {
    "deploy.yml": [`env:\n  TOKEN: ${gh}\n`, 1], "Config.swift": [`let key = "${stripe}"\n`, 1], "run.sh": [`export K=${stripe}\n`, 1],
    "app.json": [`{"k":"${google}"}`, 1], "id.pem": ["-----BEGIN " + "PRIVATE KEY-----\n", 1],
    "google-services.json": [`{"k":"${google}"}`, 0], "package-lock.json": [`{"k":"${gh}"}`, 0],
    "clean.yml": ["password: ${{ secrets.DB }}\nimage: app@sha256:" + r(64, "0a1b2c3d4e5f6789") + "\n", 0],
    "Hash.swift": [`let h = "x${r(20)}/${stripe}"\n`, 0],
  };
  try {
    for (const [name, [text]] of Object.entries(files)) writeFileSync(join(dir, name), text);
    const { issues } = scanFiles(dir);
    for (const [name, [, count]] of Object.entries(files)) expect([name, issues.filter((i) => i.file.endsWith("/" + name)).length]).toEqual([name, count]);
    for (const i of issues) for (const secret of [gh, stripe, google]) expect(i.match).not.toContain(secret.slice(0, 14));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
