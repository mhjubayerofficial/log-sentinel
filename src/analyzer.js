/**
 * Log Sentinel — defensive auth-log analysis.
 *
 * Parses SSH/auth-style log lines and flags brute-force patterns.
 * Runs fully offline. Only analyse logs from systems you own or are
 * authorised to test.
 */

const IPV4 = String.raw`(?:\d{1,3}\.){3}\d{1,3}`;

const PATTERNS = [
  {
    type: "failed",
    regex: new RegExp(
      String.raw`Failed (?:password|publickey) for (?:invalid user )?(\S+) from (${IPV4})`,
    ),
  },
  {
    type: "invalidUser",
    regex: new RegExp(String.raw`Invalid user (\S+) from (${IPV4})`),
  },
  {
    type: "accepted",
    regex: new RegExp(
      String.raw`Accepted (?:password|publickey) for (\S+) from (${IPV4})`,
    ),
  },
];

function isValidIpv4(ip) {
  return ip.split(".").every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const value = Number(part);
    return value >= 0 && value <= 255;
  });
}

function emptyIpRecord(ip) {
  return {
    ip,
    failed: 0,
    invalidUser: 0,
    accepted: 0,
    usernames: new Set(),
    failuresByUsername: new Map(),
  };
}

/**
 * @param {string} text Raw log text.
 * @param {{ bruteForceThreshold?: number }} [options]
 *   Failed/invalid attempts from one IP at or above this count raise an alert.
 * @returns {{
 *   totalLines: number, parsedEvents: number, unparsedLines: number,
 *   failed: number, invalidUser: number, accepted: number,
 *   byIp: Array<{ip:string, failed:number, invalidUser:number, accepted:number, usernames:string[]}>,
 *   targetedUsernames: Array<{username:string, attempts:number, sourceIpCount:number, sourceIps:string[]}>,
 *   alerts: Array<{type:string, severity:string, ip:string, attempts:number, message:string, username?:string, sameUsernameAttempts?:number}>
 * }}
 */
export function analyzeAuthLog(text, options = {}) {
  if (typeof text !== "string") {
    throw new TypeError("analyzeAuthLog expects log text as a string");
  }
  const threshold = options.bruteForceThreshold ?? 5;
  if (!Number.isInteger(threshold) || threshold < 1) {
    throw new RangeError("bruteForceThreshold must be a positive integer");
  }

  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== "");
  const byIp = new Map();
  const usernameAttempts = new Map();
  const successAlerts = [];
  const alertedSuccesses = new Set();
  const counts = { failed: 0, invalidUser: 0, accepted: 0 };
  let parsedEvents = 0;

  for (const line of lines) {
    for (const { type, regex } of PATTERNS) {
      const match = line.match(regex);
      if (!match) continue;
      const [, username, ip] = match;
      if (!isValidIpv4(ip)) break;

      parsedEvents += 1;
      counts[type] += 1;

      if (!byIp.has(ip)) byIp.set(ip, emptyIpRecord(ip));
      const record = byIp.get(ip);

      // Sequence matters: only failures BEFORE this success count.
      // A login that happened before the guessing started is not
      // evidence the guessing worked.
      if (type === "accepted") {
        const priorAttempts = record.failed + record.invalidUser;
        const key = `${ip}\0${username}`;
        if (priorAttempts >= threshold && !alertedSuccesses.has(key)) {
          alertedSuccesses.add(key);
          const sameUsernameAttempts =
            record.failuresByUsername.get(username) ?? 0;
          successAlerts.push({
            type: "success-after-failures",
            severity: "critical",
            ip,
            username,
            attempts: priorAttempts,
            sameUsernameAttempts,
            message:
              `${ip} logged in as "${username}" after ${priorAttempts} ` +
              `failed/invalid attempts (${sameUsernameAttempts} against ` +
              `"${username}") — investigate this account now`,
          });
        }
      }

      record[type] += 1;
      record.usernames.add(username);

      if (type !== "accepted") {
        record.failuresByUsername.set(
          username,
          (record.failuresByUsername.get(username) ?? 0) + 1,
        );
        if (!usernameAttempts.has(username)) {
          usernameAttempts.set(username, { attempts: 0, sourceIps: new Set() });
        }
        const targeted = usernameAttempts.get(username);
        targeted.attempts += 1;
        targeted.sourceIps.add(ip);
      }
      break;
    }
  }

  const ipList = [...byIp.values()]
    .map(({ failuresByUsername, ...record }) => ({
      ...record,
      usernames: [...record.usernames].sort(),
    }))
    .sort(
      (a, b) =>
        b.failed + b.invalidUser - (a.failed + a.invalidUser) ||
        a.ip.localeCompare(b.ip),
    );

  const alerts = [...successAlerts];
  for (const record of ipList) {
    const attempts = record.failed + record.invalidUser;
    if (attempts >= threshold) {
      alerts.push({
        type: "brute-force",
        severity: "high",
        ip: record.ip,
        attempts,
        message: `${record.ip} made ${attempts} failed/invalid login attempts (threshold ${threshold})`,
      });
    }
  }
  // Most urgent first: a possible compromise outranks guessing alone.
  const severityRank = { critical: 0, high: 1 };
  alerts.sort(
    (a, b) =>
      severityRank[a.severity] - severityRank[b.severity] ||
      b.attempts - a.attempts ||
      a.ip.localeCompare(b.ip),
  );

  return {
    totalLines: lines.length,
    parsedEvents,
    unparsedLines: lines.length - parsedEvents,
    ...counts,
    byIp: ipList,
    // Ranked by attempts; sourceIpCount separates one loud attacker
    // from password spraying spread across many IPs.
    targetedUsernames: [...usernameAttempts.entries()]
      .map(([username, { attempts, sourceIps }]) => ({
        username,
        attempts,
        sourceIpCount: sourceIps.size,
        sourceIps: [...sourceIps].sort(),
      }))
      .sort(
        (a, b) =>
          b.attempts - a.attempts ||
          b.sourceIpCount - a.sourceIpCount ||
          a.username.localeCompare(b.username),
      ),
    alerts,
  };
}
