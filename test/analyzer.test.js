import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeAuthLog } from "../src/analyzer.js";

const failed = (user, ip) =>
  `Dec 15 10:00:01 server sshd[123]: Failed password for ${user} from ${ip} port 22 ssh2`;

test("flags an IP at the brute-force threshold", () => {
  const log = Array.from({ length: 5 }, () => failed("root", "203.0.113.10")).join("\n");
  const result = analyzeAuthLog(log);
  assert.equal(result.failed, 5);
  assert.equal(result.alerts.length, 1);
  assert.equal(result.alerts[0].type, "brute-force");
  assert.equal(result.alerts[0].ip, "203.0.113.10");
});

test("does not flag normal occasional failures", () => {
  const log = [failed("mh", "192.0.2.5"), failed("mh", "192.0.2.5")].join("\n");
  assert.equal(analyzeAuthLog(log).alerts.length, 0);
});

test("warns when a brute-forcing IP eventually succeeds", () => {
  const lines = Array.from({ length: 6 }, () => failed("admin", "203.0.113.99"));
  lines.push(
    "Dec 15 10:05:01 server sshd[124]: Accepted password for admin from 203.0.113.99 port 22 ssh2",
  );
  const result = analyzeAuthLog(lines.join("\n"));
  // Critical first: a possible compromise outranks guessing alone.
  assert.deepEqual(
    result.alerts.map((a) => a.type),
    ["success-after-failures", "brute-force"],
  );
  assert.equal(result.alerts[0].severity, "critical");
  assert.equal(result.alerts[0].username, "admin");
  assert.equal(result.alerts[0].sameUsernameAttempts, 6);
  assert.equal(result.alerts[1].severity, "high");
});

test("counts invalid users and targeted usernames", () => {
  const log = [
    "Dec 15 10:00:01 server sshd[1]: Invalid user oracle from 198.51.100.7 port 22",
    failed("oracle", "198.51.100.7"),
    failed("root", "198.51.100.7"),
  ].join("\n");
  const result = analyzeAuthLog(log);
  assert.equal(result.invalidUser, 1);
  assert.deepEqual(result.targetedUsernames[0], {
    username: "oracle",
    attempts: 2,
    sourceIpCount: 1,
    sourceIps: ["198.51.100.7"],
  });
});

test("ignores malformed lines and invalid IPs", () => {
  const log = ["not a log line", failed("root", "999.1.1.1"), ""].join("\n");
  const result = analyzeAuthLog(log);
  assert.equal(result.parsedEvents, 0);
  assert.equal(result.unparsedLines, 2);
});

test("validates its inputs", () => {
  assert.throws(() => analyzeAuthLog(null), TypeError);
  assert.throws(() => analyzeAuthLog("", { bruteForceThreshold: 0 }), RangeError);
});

const accepted = (user, ip) =>
  `Dec 15 10:06:01 server sshd[125]: Accepted password for ${user} from ${ip} port 22 ssh2`;

test("no critical alert when the success came before the failures", () => {
  const lines = [accepted("mh", "203.0.113.50")];
  lines.push(...Array.from({ length: 6 }, () => failed("root", "203.0.113.50")));
  const result = analyzeAuthLog(lines.join("\n"));
  assert.deepEqual(result.alerts.map((a) => a.type), ["brute-force"]);
});

test("no critical alert when prior failures are below threshold", () => {
  const lines = Array.from({ length: 3 }, () => failed("mh", "192.0.2.9"));
  lines.push(accepted("mh", "192.0.2.9"));
  assert.equal(analyzeAuthLog(lines.join("\n")).alerts.length, 0);
});

test("critical alert names the account even if a different user was guessed", () => {
  const lines = Array.from({ length: 5 }, () => failed("root", "203.0.113.60"));
  lines.push(accepted("deploy", "203.0.113.60"));
  const [alert] = analyzeAuthLog(lines.join("\n")).alerts;
  assert.equal(alert.type, "success-after-failures");
  assert.equal(alert.username, "deploy");
  assert.equal(alert.sameUsernameAttempts, 0);
  assert.match(alert.message, /logged in as "deploy"/);
});

test("repeated successes after failures raise one critical alert per account", () => {
  const lines = Array.from({ length: 5 }, () => failed("root", "203.0.113.70"));
  lines.push(accepted("root", "203.0.113.70"), accepted("root", "203.0.113.70"));
  const critical = analyzeAuthLog(lines.join("\n")).alerts.filter(
    (a) => a.type === "success-after-failures",
  );
  assert.equal(critical.length, 1);
});

test("targeted usernames show password-spraying spread across IPs", () => {
  const log = [
    failed("root", "203.0.113.1"),
    failed("root", "203.0.113.2"),
    failed("root", "203.0.113.3"),
    failed("admin", "203.0.113.1"),
    failed("admin", "203.0.113.1"),
    failed("admin", "203.0.113.1"),
  ].join("\n");
  const [first, second] = analyzeAuthLog(log).targetedUsernames;
  // Equal attempts: the account hit from more IPs ranks first.
  assert.equal(first.username, "root");
  assert.equal(first.sourceIpCount, 3);
  assert.equal(second.username, "admin");
  assert.equal(second.sourceIpCount, 1);
});
