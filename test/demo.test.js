import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { SAMPLE_LOG, analyzeDemoInput, formatSummary } from "../demo.js";

test("sample log triggers critical + brute-force alerts in the demo", () => {
  const result = analyzeDemoInput(SAMPLE_LOG, 5);
  assert.equal(result.alerts.length, 2);
  assert.equal(result.alerts[0].type, "success-after-failures");
  assert.equal(result.alerts[0].severity, "critical");
  assert.equal(result.alerts[0].username, "root");
  assert.equal(result.alerts[1].type, "brute-force");
  assert.equal(result.alerts[1].ip, "203.0.113.10");
  assert.match(formatSummary(result), /8 events parsed/);
  assert.deepEqual(result.targetedUsernames[0], {
    username: "root",
    attempts: 3,
    sourceIpCount: 1,
    sourceIps: ["203.0.113.10"],
  });
});

test("demo rejects empty input and bad thresholds with friendly errors", () => {
  assert.throws(() => analyzeDemoInput("   "), /Paste a log first/);
  assert.throws(() => analyzeDemoInput(SAMPLE_LOG, 0), /positive whole number/);
  assert.throws(() => analyzeDemoInput(SAMPLE_LOG, "abc"), /positive whole number/);
});

test("demo page is offline-only and renders pasted text safely", async () => {
  const [html, js] = await Promise.all([
    readFile(new URL("../index.html", import.meta.url), "utf8"),
    readFile(new URL("../demo.js", import.meta.url), "utf8"),
  ]);
  assert.doesNotMatch(js, /\bfetch\s*\(|XMLHttpRequest|sendBeacon|localStorage/);
  assert.doesNotMatch(js, /\.innerHTML\s*=/);
  assert.match(html, /nothing is uploaded/i);
  assert.match(html, /id="log-input"/);
});
