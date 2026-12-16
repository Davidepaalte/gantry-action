import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse } from "yaml";

const action = parse(readFileSync("action.yml", "utf8"));

test("action.yml is a composite action with a name and description", () => {
  assert.equal(action.runs.using, "composite");
  assert.ok(action.name && action.description);
});

test("every input has a default, so a bare `uses:` works", () => {
  for (const [name, input] of Object.entries(action.inputs)) assert.notEqual(input.default, undefined, `${name} needs a default`);
});

test("the action carries no engine: nothing installs or runs webapp-pipeline", () => {
  const text = readFileSync("action.yml", "utf8");
  assert.doesNotMatch(text, /npm install|webapp_pipeline|webapp-pipeline "/);
});

test("every run step names its shell", () => {
  for (const step of action.runs.steps) if (step.run) assert.equal(step.shell, "bash", `${step.name}: shell`);
});

test("inputs reach shell scripts only through env, never inlined into run:", () => {
  for (const step of action.runs.steps) {
    if (step.run) assert.doesNotMatch(step.run, /\$\{\{\s*inputs\./, `${step.name} inlines an input into its script`);
  }
});

test("third-party actions are pinned to a full commit SHA", () => {
  for (const step of action.runs.steps) {
    if (step.uses) assert.match(step.uses, /@[0-9a-f]{40}$/, `${step.uses} is not pinned to a commit`);
  }
});
