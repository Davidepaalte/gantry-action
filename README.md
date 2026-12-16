# gantry-action

The GitHub Action Gantry adds to a customer's repository. It installs the [webapp-pipeline](https://github.com/Davidepaalte/webapp_pipeline) engine at the version Gantry asks for and runs it there, in the customer's own GitHub Actions, so the customer's code never runs on Gantry's servers.

Gantry writes the workflow that uses it (`.github/workflows/gantry.yml`, added by pull request). By hand it looks like this:

```yaml
on: workflow_dispatch
jobs:
  pipeline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the secret scan reads every commit
      - uses: Davidepaalte/gantry-action@v0
        with:
          engine-version: v0.6.0
          command: run --events
```

| Input | Default | |
| --- | --- | --- |
| `engine-version` | required | webapp-pipeline tag, such as `v0.6.0` |
| `command` | `run` | Engine command and arguments |
| `working-directory` | `.` | Where `webapp-pipeline.json` is |

Output `exit-code`: the engine's exit code (0 passed, 1 failed or blocked, 2 a scanner failed or bad usage, 130 cancelled).

**Status:** phase 0. Sending events and files back to Gantry arrives in phase 1. This repository must be public for customers' private repositories to use it, and the engine must be installable from their runners (see the open decision in the Gantry build plan).
