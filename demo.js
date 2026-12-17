import { analyzeAuthLog } from "./src/analyzer.js";

/** Fictional sample using documentation IP ranges only (RFC 5737). */
export const SAMPLE_LOG = [
  "Dec 15 09:12:01 lab-server sshd[101]: Failed password for root from 203.0.113.10 port 51234 ssh2",
  "Dec 15 09:12:03 lab-server sshd[101]: Failed password for root from 203.0.113.10 port 51234 ssh2",
  "Dec 15 09:12:05 lab-server sshd[101]: Invalid user admin from 203.0.113.10 port 51236 ssh2",
  "Dec 15 09:12:07 lab-server sshd[101]: Failed password for admin from 203.0.113.10 port 51236 ssh2",
  "Dec 15 09:12:09 lab-server sshd[101]: Failed password for ubuntu from 203.0.113.10 port 51238 ssh2",
  "Dec 15 09:12:11 lab-server sshd[101]: Failed password for root from 203.0.113.10 port 51240 ssh2",
  "Dec 15 09:12:13 lab-server sshd[101]: Accepted password for root from 203.0.113.10 port 51242 ssh2",
  "Dec 15 09:15:44 lab-server sshd[140]: Accepted publickey for mh from 192.0.2.25 port 60122 ssh2",
].join("\n");

/**
 * Analyse pasted log text for the demo.
 * Pure and offline: no fetch, no upload, no storage.
 */
export function analyzeDemoInput(text, threshold = 5) {
  if (typeof text !== "string" || text.trim() === "") {
    throw new Error("Paste a log first, or load the sample log.");
  }
  const parsedThreshold = Number(threshold);
  if (!Number.isInteger(parsedThreshold) || parsedThreshold < 1) {
    throw new Error("Threshold must be a positive whole number.");
  }
  return analyzeAuthLog(text, { bruteForceThreshold: parsedThreshold });
}

/** One-line summary shown above the detailed results. */
export function formatSummary(result) {
  return (
    `${result.parsedEvents} events parsed from ${result.totalLines} lines · ` +
    `${result.failed} failed · ${result.invalidUser} invalid-user · ` +
    `${result.accepted} accepted · ${result.alerts.length} alert(s)`
  );
}

function renderList(element, items, emptyText) {
  element.replaceChildren();
  const rows = items.length > 0 ? items : [emptyText];
  for (const item of rows) {
    const li = document.createElement("li");
    li.textContent = item; // textContent only: pasted logs can never inject HTML
    element.appendChild(li);
  }
}

function wireDemo() {
  const logInput = document.querySelector("#log-input");
  const thresholdInput = document.querySelector("#threshold");
  const summary = document.querySelector("#summary");
  const alerts = document.querySelector("#alerts");
  const byIp = document.querySelector("#by-ip");
  const targeted = document.querySelector("#targeted");
  const error = document.querySelector("#error");

  document.querySelector("#load-sample").addEventListener("click", () => {
    logInput.value = SAMPLE_LOG;
    error.textContent = "";
    logInput.focus();
  });

  document.querySelector("#clear").addEventListener("click", () => {
    logInput.value = "";
    summary.textContent = "No analysis yet.";
    error.textContent = "";
    renderList(alerts, [], "No alerts yet.");
    renderList(byIp, [], "Nothing to show yet.");
    renderList(targeted, [], "Nothing to show yet.");
    logInput.focus();
  });

  document.querySelector("#analyze").addEventListener("click", () => {
    try {
      const result = analyzeDemoInput(logInput.value, thresholdInput.value);
      error.textContent = "";
      summary.textContent = formatSummary(result);
      renderList(
        alerts,
        result.alerts.map(
          (alert) =>
            `${alert.severity === "critical" ? "🚨 CRITICAL" : "⚠️ HIGH"}: ${alert.message}`,
        ),
        "✅ No alerts at this threshold.",
      );
      renderList(
        byIp,
        result.byIp.map(
          (record) =>
            `${record.ip} — ${record.failed} failed, ${record.invalidUser} invalid-user, ` +
            `${record.accepted} accepted (users: ${record.usernames.join(", ")})`,
        ),
        "No SSH login events recognised in this log.",
      );
      renderList(
        targeted,
        result.targetedUsernames
          .slice(0, 10)
          .map(
            ({ username, attempts, sourceIpCount }) =>
              `${username} — ${attempts} attempt(s) from ${sourceIpCount} IP(s)`,
          ),
        "No targeted usernames found.",
      );
    } catch (err) {
      error.textContent = err.message;
    }
  });
}

if (typeof document !== "undefined") {
  wireDemo();
}
