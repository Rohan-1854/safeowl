// Writes THIRD-PARTY-LICENSES.txt: the license texts of everything shipped.
import { execSync } from "node:child_process";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const texts = new Map(), missing = [];
function add(name, license, folder) {
  const files = readdirSync(folder, { withFileTypes: true }).filter((f) => f.isFile() && /^((mit|apache)-)?(licen[sc]e|copying|notice|unlicense)/i.test(f.name));
  if (!files.length) missing.push(`${name} (${license ?? "see its project page"})`);
  for (const f of files) {
    const text = readFileSync(join(folder, f.name), "utf8").replace(/\r/g, "").trim();
    texts.set(text, [...(texts.get(text) ?? []), `${name} (${license})`]);
  }
}
const meta = JSON.parse(execSync("cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc", { maxBuffer: 1 << 28 }));
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
const used = new Set(), todo = [...meta.workspace_members];
while (todo.length) {
  const id = todo.pop();
  if (used.has(id)) continue;
  used.add(id);
  for (const d of nodes.get(id).deps) if (d.dep_kinds.some((k) => k.kind === null)) todo.push(d.pkg);
}
for (const p of meta.packages) if (p.source && used.has(p.id)) add(`${p.name} ${p.version}`, p.license, dirname(p.manifest_path));
for (const n of ["react", "react-dom", "scheduler", "@tauri-apps/api"]) {
  const p = JSON.parse(readFileSync(`node_modules/${n}/package.json`, "utf8"));
  add(`${n} ${p.version}`, p.license, `node_modules/${n}`);
}
const line = "=".repeat(70);
writeFileSync("THIRD-PARTY-LICENSES.txt", "SafeOwl includes the software below.\n" +
  [...texts].map(([t, who]) => `\n${line}\n${[...new Set(who)].join("\n")}\n${line}\n${t}\n`).join("") +
  (missing.length ? `\n${line}\nNo license file in the package; license named by its author:\n${missing.join("\n")}\n` : ""));
console.log(`${used.size} Rust packages, ${texts.size} texts, ${missing.length} without a file`);
