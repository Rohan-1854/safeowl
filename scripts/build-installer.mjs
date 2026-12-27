// Builds the installer without the builder's folder names inside it, prints
// its SHA-256, and stops if a user name is still found in the programs.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { fileURLToPath } from "node:url";

const project = fileURLToPath(new URL("..", import.meta.url)).replace(/[\\/]$/, "");
const flags = [[homedir(), "home"], [project, "safeowl"]].map(([from, to]) => `--remap-path-prefix=${from}=${to}`);
const result = spawnSync("npx tauri build --config src-tauri/installer.json", {
  cwd: project, stdio: "inherit", shell: true, env: { ...process.env, CARGO_ENCODED_RUSTFLAGS: flags.join("\x1f") },
});
if (result.status !== 0) process.exit(result.status ?? 1);

const name = userInfo().username.toLowerCase();
for (const file of ["safeowl.exe", "safeowl-service.exe"]) {
  const bytes = readFileSync(`${project}/target/release/${file}`);
  const found = ["latin1", "utf16le"].some((e) => bytes.toString(e).toLowerCase().includes(`users\\${name}`));
  if (found) { console.error(`${file} still contains your user name. Do not share this build.`); process.exit(1); }
}
const { version } = JSON.parse(readFileSync(`${project}/package.json`, "utf8"));
const installer = `SafeOwl_${version}_x64-setup.exe`;
console.log(`No user name found.\n${createHash("sha256").update(readFileSync(`${project}/target/release/bundle/nsis/${installer}`)).digest("hex")}  ${installer}`);
