// The collector: run the open-source scanners on a checked-out project and
// leave everything an analysis needs in one folder, for the workflow to
// upload. It runs the same tools, from the same pinned images, with the same
// arguments as the webapp-pipeline engine's security stage, but holds none of
// the engine's logic: it does not parse, fingerprint or judge anything.
//
// Output folder (the "bundle"):
//   scan/<tool output>    gitleaks.sarif, semgrep.sarif, osv.json, shellcheck.json
//   scan/manifest.json    each scanner's exit code, or why it was skipped
//   scan/sbom.cdx.json    the dependency list (CycloneDX, from Syft), dev
//                         dependencies included; collector.json says how it went
//   webapp-pipeline.json, security/policy.json, security/baseline.json,
//   package.json, the configured lockfiles, and the files shellcheck flagged
//
// Usage: node collect.mjs [--dir PROJECT] [--out BUNDLE] [--timeout SECONDS]
import { spawn } from "node:child_process";
import { cpSync, createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const COLLECTOR_VERSION = 2;
const HERE = dirname(fileURLToPath(import.meta.url));
const IMAGES = JSON.parse(readFileSync(join(HERE, "..", "images.json"), "utf8"));

const DEFAULT_SCANNERS = {
  secrets: { enabled: true, history: true },
  shell: { enabled: true, paths: ["scripts/*.sh", "*.sh"] },
  sast: { enabled: true, paths: ["src"], rules: ["p/default", "p/javascript", "p/secrets"] },
  sca: { enabled: true, lockfiles: ["package-lock.json"] },
};

export function loadScannerConfig(root) {
  const path = join(root, "webapp-pipeline.json");
  if (!existsSync(path)) throw new Error("webapp-pipeline.json is missing: Gantry adds it with the workflow");
  const raw = JSON.parse(readFileSync(path, "utf8"));
  const out = {};
  for (const [cat, defaults] of Object.entries(DEFAULT_SCANNERS)) out[cat] = { ...defaults, ...(raw.scanners?.[cat] ?? {}) };
  return out;
}

// --- globbing: `*` within a name, `**` across folders (as in the engine) ----
const SKIP = new Set(["node_modules", ".git", ".pipeline", "dist", ".output"]);
function toRegex(pattern) {
  let re = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "*" && pattern[i + 1] === "*") {
      re += pattern[i + 2] === "/" ? "(?:.*/)?" : ".*";
      i += pattern[i + 2] === "/" ? 2 : 1;
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  // The patterns are the project's own scanner paths, run on the project's own runner.
  return new RegExp(`^${re}$`); // nosemgrep
}
function walk(root, dir, files) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (SKIP.has(e.name)) continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) walk(root, full, files);
    else if (e.isFile()) files.push(relative(root, full).split(sep).join("/"));
  }
}
export function glob(root, patterns) {
  const all = [];
  walk(root, root, all);
  const res = patterns.map(toRegex);
  return all.filter((f) => res.some((r) => r.test(f))).sort();
}
const isDir = (root, p) => { try { return statSync(join(root, p)).isDirectory(); } catch { return false; } };

/** What to run: one entry per tool, with its arguments or the reason to skip. */
export function plan(root, cfg) {
  const entry = (category, tool, image, file, argsOrNull, skip) => {
    if (cfg[category].enabled === false) return { category, tool, image, file, skipped: "disabled in webapp-pipeline.json" };
    return argsOrNull ? { category, tool, image, file, args: argsOrNull } : { category, tool, image, file, skipped: skip };
  };
  const shellFiles = glob(root, cfg.shell.paths ?? []);
  const sastPaths = (cfg.sast.paths ?? []).filter((p) => isDir(root, p) || existsSync(join(root, p)));
  const locks = (cfg.sca.lockfiles ?? []).filter((l) => existsSync(join(root, l)));
  const history = cfg.secrets.history !== false && existsSync(join(root, ".git"));
  return [
    entry("secrets", "gitleaks", "gitleaks", "gitleaks.sarif",
      [history ? "git" : "dir", "--no-banner", "--report-format", "sarif", "--report-path", "-", "--exit-code", "0", "/src"]),
    entry("shell", "shellcheck", "shellcheck", "shellcheck.json",
      shellFiles.length ? ["-f", "json1", ...shellFiles.map((f) => `/src/${f}`)] : null, "nothing to scan"),
    entry("sast", "semgrep", "semgrep", "semgrep.sarif",
      sastPaths.length && (cfg.sast.rules ?? []).length
        ? ["semgrep", "scan", "--metrics=off", "--disable-version-check", ...cfg.sast.rules.flatMap((r) => ["--config", r]), "--sarif", "--quiet", ...sastPaths.map((p) => `/src/${p}`)]
        : null, "nothing to scan"),
    entry("sca", "osv-scanner", "osv-scanner", "osv.json",
      locks.length ? ["scan", "source", "--format", "json", ...locks.flatMap((l) => ["--lockfile", `/src/${l}`])] : null, "nothing to scan"),
  ];
}

/**
 * The SBOM: Syft reads only the lockfiles and package.json, each mounted on
 * its own, so a checkout with node_modules or build output lists what the
 * lockfile pins and nothing else. Dev dependencies are included because the
 * dependency audit covers them too; Gantry marks them from package.json.
 */
export function sbomPlan(root, cfg) {
  const locks = (cfg.sca.lockfiles ?? []).filter((l) => existsSync(join(root, l)));
  if (cfg.sca.enabled === false) return { skipped: "dependency audit disabled in webapp-pipeline.json" };
  if (!locks.length) return { skipped: "no lockfile" };
  return {
    files: [...locks, ...(existsSync(join(root, "package.json")) ? ["package.json"] : [])],
    env: { SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES: "true", SYFT_CHECK_FOR_APP_UPDATE: "false" },
    args: ["scan", "dir:/src", "-o", "cyclonedx-json", "-q"],
  };
}

// The project is mounted read-only, and git is told the mount is safe: the
// container's user does not own the checkout. With `files`, only those files
// are mounted, each at its own path under /src.
export const dockerArgs = (root, image, args, uid, { files, env } = {}) => [
  "run", "--rm", "--network", "bridge",
  ...(uid === undefined ? [] : ["--user", uid]),
  ...(files ? files.flatMap((f) => ["-v", `${join(root, f)}:/src/${f}:ro`]) : ["-v", `${root}:/src:ro`]),
  ...Object.entries(env ?? {}).flatMap(([k, v]) => ["-e", `${k}=${v}`]),
  "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=/src",
  IMAGES[image].image, ...args,
];

function run(args, stdoutFile, stderrFile, timeoutSec) {
  return new Promise((resolve) => {
    const out = createWriteStream(stdoutFile);
    const err = createWriteStream(stderrFile);
    const p = spawn("docker", args);
    p.stdout.pipe(out);
    p.stderr.pipe(err);
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; p.kill("SIGKILL"); }, timeoutSec * 1000);
    p.on("error", (e) => { clearTimeout(timer); err.write(e.message); resolve(125); });
    p.on("close", (code) => { clearTimeout(timer); out.end(() => resolve(timedOut ? 124 : (code ?? 1))); });
  });
}

const copyIfThere = (root, bundle, rel) => {
  const from = join(root, rel);
  if (!existsSync(from)) return false;
  mkdirSync(dirname(join(bundle, rel)), { recursive: true });
  cpSync(from, join(bundle, rel));
  return true;
};

export async function collect({ root, out, timeoutSec = 300, uid, log = console.log, runner = run }) {
  const cfg = loadScannerConfig(root);
  const scanDir = join(out, "scan");
  mkdirSync(scanDir, { recursive: true });

  const manifest = { collector: COLLECTOR_VERSION, started: new Date().toISOString(), tools: {} };
  for (const t of plan(root, cfg)) {
    if (t.skipped) { manifest.tools[t.tool] = { skipped: t.skipped }; log(`${t.tool.padEnd(12)} skipped: ${t.skipped}`); continue; }
    const t0 = Date.now();
    const code = await runner(dockerArgs(root, t.image, t.args, uid), join(scanDir, t.file), join(scanDir, `${t.file}.log`), timeoutSec);
    manifest.tools[t.tool] = { exit: code, version: IMAGES[t.image].version };
    log(`${t.tool.padEnd(12)} exit ${code} (${Math.round((Date.now() - t0) / 1000)}s)`);
  }
  // The SBOM is not a scanner, so it stays out of manifest.json (which the
  // engine's analysis reads as the list of scanners) and goes in collector.json.
  const sb = sbomPlan(root, cfg);
  if (sb.skipped) { manifest.sbom = { skipped: sb.skipped }; log(`${"syft".padEnd(12)} skipped: ${sb.skipped}`); }
  else {
    const t0 = Date.now();
    const code = await runner(dockerArgs(root, "syft", sb.args, uid, { files: sb.files, env: sb.env }), join(scanDir, "sbom.cdx.json"), join(scanDir, "sbom.cdx.json.log"), timeoutSec);
    manifest.sbom = { exit: code, version: IMAGES.syft.version, file: "sbom.cdx.json" };
    log(`${"syft".padEnd(12)} exit ${code} (${Math.round((Date.now() - t0) / 1000)}s)`);
  }
  manifest.finished = new Date().toISOString();
  // The tool names are the manifest's keys, as the engine's analyze reads them.
  writeFileSync(join(scanDir, "manifest.json"), JSON.stringify(Object.fromEntries(Object.entries(manifest.tools)), null, 2) + "\n");
  writeFileSync(join(scanDir, "collector.json"), JSON.stringify({ collector: manifest.collector, started: manifest.started, finished: manifest.finished, sbom: manifest.sbom }, null, 2) + "\n");

  // What analysis reads besides the tools' output.
  const files = ["webapp-pipeline.json", "security/policy.json", "security/baseline.json", "package.json", ...(cfg.sca.lockfiles ?? [])];
  try {
    const flagged = JSON.parse(readFileSync(join(scanDir, "shellcheck.json"), "utf8")).comments ?? [];
    for (const c of flagged) files.push(String(c.file).replace(/^\/src\//, ""));
  } catch { /* no shellcheck output */ }
  for (const rel of new Set(files)) copyIfThere(root, out, rel);
  return manifest;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const arg = (name, fallback) => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : fallback; };
  const root = resolve(arg("dir", "."));
  const out = resolve(arg("out", ".gantry-collect"));
  const uid = process.getuid ? `${process.getuid()}:${process.getgid()}` : undefined;
  const m = await collect({ root, out, timeoutSec: Number(arg("timeout", "300")), uid });
  // A tool that could not run is for the analysis to judge; the collector
  // itself succeeded as long as it wrote the bundle.
  console.log(`bundle written to ${out}`);
  process.exit(Object.keys(m.tools).length ? 0 : 1);
}
