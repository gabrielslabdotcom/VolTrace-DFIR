// Every file that names the version must agree, and so must the tag.
import { readFileSync } from "node:fs";

const json = (path) => JSON.parse(readFileSync(path, "utf8")).version;
const found = {
  "Cargo.toml": /^version = "(.+)"$/m.exec(readFileSync("Cargo.toml", "utf8"))?.[1],
  "src-tauri/tauri.conf.json": json("src-tauri/tauri.conf.json"),
  "ui/package.json": json("ui/package.json"),
  "ui/package-lock.json": json("ui/package-lock.json"),
};
const tag = process.argv[2];
if (tag) found.tag = tag.replace(/^v/, "");
if (new Set(Object.values(found)).size !== 1) {
  console.error("The versions do not agree:", found);
  process.exit(1);
}
console.log(found["Cargo.toml"]);
