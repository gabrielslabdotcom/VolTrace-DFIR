// Collect the licenses of everything compiled into the app.
// Usage: node scripts/licenses.mjs <rust target>...
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const targets = process.argv.slice(2);
if (!targets.length) throw new Error("Name at least one Rust target.");
const run = (program, args) => execFileSync(program, args, { encoding: "utf8", maxBuffer: 1 << 28 });

const wanted = new Set(targets.flatMap((target) =>
  run("cargo", ["tree", "--locked", "-p", "voltrace", "-e", "normal", "--target", target, "--prefix", "none", "-f", "{p}"])
    .split(/\r?\n/).filter(Boolean).map((line) => line.split(" ").slice(0, 2).join(" v").replace("vv", "v"))));
const crates = JSON.parse(run("cargo", ["metadata", "--locked", "--format-version", "1"])).packages
  .filter((item) => item.source && wanted.has(`${item.name} v${item.version}`))
  .map((item) => ({ name: item.name, version: item.version, license: item.license ?? "See text", source: item.repository, dir: dirname(item.manifest_path) }));

const lock = JSON.parse(readFileSync("ui/package-lock.json", "utf8")).packages;
const scripts = Object.entries(lock).filter(([path, item]) => path && !item.dev && !item.optional).map(([path, item]) => ({
  name: path.replace(/^.*node_modules\//, ""), version: item.version, license: item.license ?? "See text", dir: join("ui", path),
}));

const all = [...crates, ...scripts].sort((a, b) => a.name.localeCompare(b.name));
if (crates.length < 50 || scripts.length < 3) throw new Error(`Only ${crates.length} crates and ${scripts.length} scripts were found.`);
// Many packages share the same text, so each text is printed once.
const texts = new Map();
for (const item of all) {
  if (!existsSync(item.dir)) throw new Error(`${item.name} is not installed.`);
  const files = readdirSync(item.dir).filter((name) => /^(licen[sc]e|copying|notice|unlicense)/i.test(name) && !/\.(rs|js|json|toml|html)$/i.test(name));
  for (const file of files) {
    let text;
    try { text = readFileSync(join(item.dir, file), "utf8").replace(/\r/g, "").trim(); } catch { continue; } // A folder
    texts.set(text, [...(texts.get(text) ?? []), `${item.name} ${item.version}`]);
  }
  if (!files.length) item.license += " (the package has no license file)";
}
const rule = "=".repeat(78);
const out = [
  "VolTrace DFIR includes these packages.", "",
  ...all.map((item) => `${item.name} ${item.version}: ${item.license}${item.source ? `. Source: ${item.source}` : ""}`),
  ...[...texts].flatMap(([text, names]) => ["", rule, [...new Set(names)].join(", "), rule, "", text]), "",
].join("\n");
mkdirSync("target", { recursive: true });
writeFileSync("target/THIRD-PARTY-LICENSES.txt", out);
console.log(`${all.length} packages, ${texts.size} license texts`);
