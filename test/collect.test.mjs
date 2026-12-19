import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { collect, dockerArgs, glob, loadScannerConfig, plan, sbomPlan } from "../src/collect.mjs";

function project(files, config = {}) {
  const root = mkdtempSync(join(tmpdir(), "gantry-collect-"));
  const put = (rel, body) => {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), typeof body === "string" ? body : JSON.stringify(body));
  };
  put("webapp-pipeline.json", { version: 1, stages: [], scanners: config });
  for (const [rel, body] of Object.entries(files)) put(rel, body);
  return root;
}
const byTool = (p) => Object.fromEntries(p.map((t) => [t.tool, t]));

describe("plan", () => {
  test("defaults: nothing to scan means skipped, with the engine's wording", () => {
    const root = project({});
    const p = byTool(plan(root, loadScannerConfig(root)));
    assert.equal(p["shellcheck"].skipped, "nothing to scan");
    assert.equal(p["semgrep"].skipped, "nothing to scan");
    assert.equal(p["osv-scanner"].skipped, "nothing to scan");
    assert.ok(p["gitleaks"].args, "the secret scan always runs");
  });

  test("gitleaks reads history only in a git checkout, and only when asked", () => {
    const withGit = project({ ".git/HEAD": "x" });
    assert.equal(byTool(plan(withGit, loadScannerConfig(withGit))).gitleaks.args[0], "git");
    const noGit = project({});
    assert.equal(byTool(plan(noGit, loadScannerConfig(noGit))).gitleaks.args[0], "dir");
    const off = project({ ".git/HEAD": "x" }, { secrets: { history: false } });
    assert.equal(byTool(plan(off, loadScannerConfig(off))).gitleaks.args[0], "dir");
  });

  test("semgrep, osv and shellcheck get the configured targets", () => {
    const root = project({ "src/a.ts": "", "scripts/run.sh": "", "package-lock.json": "{}" }, { sast: { paths: ["src"], rules: ["p/default"] } });
    const p = byTool(plan(root, loadScannerConfig(root)));
    assert.deepEqual(p.semgrep.args.slice(-2), ["--quiet", "/src/src"]);
    assert.deepEqual(p.shellcheck.args, ["-f", "json1", "/src/scripts/run.sh"]);
    assert.deepEqual(p["osv-scanner"].args, ["scan", "source", "--format", "json", "--lockfile", "/src/package-lock.json"]);
  });

  test("a disabled scanner is skipped as disabled", () => {
    const root = project({}, { secrets: { enabled: false } });
    assert.equal(byTool(plan(root, loadScannerConfig(root))).gitleaks.skipped, "disabled in webapp-pipeline.json");
  });
});

describe("dockerArgs", () => {
  const a = dockerArgs("/work/app", "semgrep", ["semgrep", "scan"], "1001:121");
  test("the project is mounted read-only and the image is a digest", () => {
    assert.ok(a.includes("/work/app:/src:ro"));
    assert.ok(a.some((x) => /@sha256:[0-9a-f]{64}$/.test(x)));
  });
  test("it runs as the runner's user, not root", () => assert.deepEqual(a.slice(a.indexOf("--user"), a.indexOf("--user") + 2), ["--user", "1001:121"]));
});

describe("sbom", () => {
  test("Syft sees only the lockfiles and package.json, dev dependencies included", () => {
    const root = project({ "package.json": { name: "d" }, "bun.lock": "{}", "src/a.ts": "" }, { sca: { lockfiles: ["bun.lock", "package-lock.json"] } });
    const p = sbomPlan(root, loadScannerConfig(root));
    assert.deepEqual(p.files, ["bun.lock", "package.json"]);
    assert.equal(p.env.SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES, "true");
    const a = dockerArgs(root, "syft", p.args, "1001:121", { files: p.files, env: p.env });
    assert.ok(a.includes(`${join(root, "bun.lock")}:/src/bun.lock:ro`));
    assert.ok(!a.includes(`${root}:/src:ro`), "the whole checkout is not mounted");
    assert.ok(a.includes("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true"));
  });
  test("no lockfile or the dependency audit off: skipped, with the reason", () => {
    const none = project({ "package.json": { name: "d" } });
    assert.equal(sbomPlan(none, loadScannerConfig(none)).skipped, "no lockfile");
    const off = project({ "package-lock.json": "{}" }, { sca: { enabled: false } });
    assert.match(sbomPlan(off, loadScannerConfig(off)).skipped, /disabled/);
  });
});

describe("collect", () => {
  // A stand-in for Docker: writes each tool's output file and returns an exit code.
  const fake = (codes, outputs = {}) => async (args, stdoutFile) => {
    const tool = ["gitleaks", "shellcheck", "semgrep", "osv-scanner", "syft"].find((t) => args.some((x) => x.includes(`/${t}@`)));
    writeFileSync(stdoutFile, outputs[tool] ?? "{}");
    return codes[tool] ?? 0;
  };

  test("the bundle holds the outputs, a manifest and the files analysis reads", async () => {
    const root = project(
      { "src/a.ts": "", "scripts/run.sh": "echo $x", "package.json": { name: "d" }, "package-lock.json": "{}", "security/policy.json": { mode: "report" }, ".env": "SECRET=1" },
      { sast: { paths: ["src"], rules: ["p/default"] } },
    );
    const out = join(root, "..", `${Date.now()}-bundle`);
    const shell = JSON.stringify({ comments: [{ file: "/src/scripts/run.sh", line: 1, level: "warning", code: 2086, message: "m" }] });
    const m = await collect({ root, out, log: () => {}, runner: fake({ semgrep: 1 }, { shellcheck: shell }) });
    assert.equal(m.tools.semgrep.exit, 1);
    const manifest = JSON.parse(readFileSync(join(out, "scan/manifest.json"), "utf8"));
    assert.equal(manifest.gitleaks.exit, 0);
    for (const f of ["scan/gitleaks.sarif", "webapp-pipeline.json", "package.json", "package-lock.json", "security/policy.json", "scripts/run.sh"]) {
      assert.ok(existsSync(join(out, f)), `${f} is in the bundle`);
    }
    assert.ok(!existsSync(join(out, ".env")), "files analysis does not read stay out of the bundle");
    assert.ok(!existsSync(join(out, "src")), "source folders stay out of the bundle");
    assert.ok(existsSync(join(out, "scan/sbom.cdx.json")), "the SBOM is in the bundle");
    assert.equal(manifest.syft, undefined, "the SBOM is not listed as a scanner");
    assert.deepEqual(JSON.parse(readFileSync(join(out, "scan/collector.json"), "utf8")).sbom, { exit: 0, version: "1.54.0", file: "sbom.cdx.json" });
  });

  test("a tool that could not run is recorded with its exit code, never dropped", async () => {
    const root = project({ "src/a.ts": "" }, { sast: { paths: ["src"], rules: ["p/default"] } });
    const out = join(root, "..", `${Date.now()}-b2`);
    const m = await collect({ root, out, log: () => {}, runner: fake({ gitleaks: 125 }) });
    assert.equal(m.tools.gitleaks.exit, 125);
  });

  test("a missing config is a clear error", async () => {
    const root = mkdtempSync(join(tmpdir(), "gantry-empty-"));
    await assert.rejects(collect({ root, out: join(root, "o"), log: () => {} }), /webapp-pipeline\.json is missing/);
  });
});

describe("glob", () => {
  test("matches like the engine's: * in a folder, ** across folders, node_modules skipped", () => {
    const root = project({ "a.sh": "", "scripts/b.sh": "", "scripts/deep/c.sh": "", "node_modules/x/d.sh": "" });
    assert.deepEqual(glob(root, ["scripts/*.sh"]), ["scripts/b.sh"]);
    assert.deepEqual(glob(root, ["**/*.sh"]), ["a.sh", "scripts/b.sh", "scripts/deep/c.sh"]);
  });
});

describe("the workflow template", () => {
  const wf = parse(readFileSync("templates/gantry.yml", "utf8"));
  const steps = wf.jobs.gantry.steps;
  test("it can only read the repository", () => assert.deepEqual(wf.permissions, { contents: "read" }));
  test("it checks out the whole history without leaving credentials behind", () => {
    const c = steps.find((s) => s.uses?.startsWith("actions/checkout"));
    assert.equal(c.with["fetch-depth"], 0);
    assert.equal(c.with["persist-credentials"], false);
  });
  test("every action, Gantry's own included, is pinned to a commit with its version noted", () => {
    // YAML drops comments, so read the version notes from the text.
    const text = readFileSync(new URL("../templates/gantry.yml", import.meta.url), "utf8");
    for (const s of steps) {
      if (!s.uses) continue;
      assert.match(s.uses, /@[0-9a-f]{40}$/, s.uses);
      assert.match(text, new RegExp(`${s.uses.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")} # v\\d+\\.\\d+\\.\\d+`), `${s.uses} has no version note`);
    }
  });
  test("the build is kept for deploys only when the checks passed, never for a pull request", () => {
    const keep = steps.find((s) => s.name === "Keep the build");
    assert.ok(keep, "no Keep the build step");
    assert.equal(keep.with.name, "gantry-build");
    assert.equal(keep.if, "${{ success() && github.event_name != 'pull_request' }}");
    assert.equal(steps.at(-1), keep, "it comes after Collect");
  });
  test("starting a run from Gantry always works", () => assert.ok("workflow_dispatch" in wf.on));
  test("Gantry's pinned commit is the tag the note names", () => {
    const text = readFileSync(new URL("../templates/gantry.yml", import.meta.url), "utf8");
    const m = /Davidepaalte\/gantry-action@([0-9a-f]{40}) # (v[\d.]+)/.exec(text);
    assert.ok(m, "gantry-action is not pinned with a note");
    let tagged;
    try {
      tagged = execFileSync("git", ["rev-parse", `${m[2]}^{commit}`], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch {
      return; // a shallow clone without tags cannot check this
    }
    assert.equal(m[1], tagged);
  });
  test("the scan still runs when a check failed", () => {
    const c = steps.find((s) => s.uses?.startsWith("Davidepaalte/gantry-action"));
    assert.match(c.if, /!cancelled\(\)/);
  });
});
