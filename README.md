# gantry-action

The GitHub Action Gantry adds to a customer's repository. It runs the open-source scanners on the checked-out project and uploads their raw output as a workflow artifact. Gantry then reads that artifact and does the analysis on its own side.

The Action holds no engine and no secrets. It does not parse, fingerprint or judge anything: it runs the same tools, from the same digest-pinned images and with the same arguments as the [webapp-pipeline](https://github.com/Davidepaalte/webapp_pipeline) security stage, so what Gantry analyzes is what a local run would have found. The customer's code runs only on the customer's own runner.

## What a run does

1. Reads `webapp-pipeline.json` for the scanner settings (paths, rules, lockfiles, history).
2. Runs gitleaks, shellcheck, semgrep and osv-scanner in Docker, with the project mounted read-only.
3. Writes a bundle: each tool's output in `scan/`, a `scan/manifest.json` with every tool's exit code (or why it was skipped), and only the files analysis reads (`webapp-pipeline.json`, `security/policy.json`, `package.json`, the lockfiles, and the files shellcheck flagged).
4. Uploads the bundle as the artifact `gantry-bundle` (kept 14 days).

A tool that could not run is recorded with its exit code, so a failed scan can never pass as a clean one. Source folders, `.env` files and everything else stay out of the bundle.

## Use

Gantry adds `.github/workflows/gantry.yml` by pull request ([templates/gantry.yml](templates/gantry.yml)). By hand, after checking out with full history:

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0          # the secret scan reads every commit
    persist-credentials: false
- uses: Davidepaalte/gantry-action@90c7b35b7e2a5155c57ff603cc6ecd9fe185eaab # v0.2.0
```

| Input | Default | |
| --- | --- | --- |
| `working-directory` | `.` | Where `webapp-pipeline.json` is |
| `artifact-name` | `gantry-bundle` | Gantry looks for this name |
| `timeout` | `300` | Seconds each scanner may run before it counts as failed |

## Try it locally

```bash
node src/collect.mjs --dir path/to/project --out /tmp/bundle
webapp-pipeline analyze --from /tmp/bundle      # needs the engine
```

## Keeping in step with the engine

`src/collect.mjs` repeats the engine's scanner arguments and `images.json`. When the engine changes a scanner (a flag, a rule set, an image digest), change both. The engine's `analyze` command reads this bundle's layout, documented at the top of `lib/analyze.mjs` in the engine.

**Status:** phase 1. Gantry reading the artifact through the GitHub App comes with the API.
