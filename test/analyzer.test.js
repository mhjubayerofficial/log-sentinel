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
  assert.deepEqual(
    result.alerts.map((a) => a.type),
    ["brute-force", "success-after-failures"],
  );
});

test("counts invalid users and targeted usernames", () => {
  const log = [
    "Dec 15 10:00:01 server sshd[1]: Invalid user oracle from 198.51.100.7 port 22",
    failed("oracle", "198.51.100.7"),
    failed("root", "198.51.100.7"),
  ].join("\n");
  const result = analyzeAuthLog(log);
  assert.equal(result.invalidUser, 1);
  assert.deepEqual(result.targetedUsernames[0], { username: "oracle", attempts: 2 });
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
