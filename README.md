# Log Sentinel

A small, defensive JavaScript tool that analyses SSH/auth logs and flags brute-force login attempts.

Built in public by [MH Jubayer](https://github.com/mhjubayerofficial) while studying Computer Network and Protocol Technology and building a career in cybersecurity.

## What it detects

- **Brute force** — one IP making many failed/invalid login attempts (default threshold: 5)
- **Success after failures** — an IP that eventually logs in after repeated failures, which needs immediate investigation
- **Targeted usernames** — which accounts attackers are guessing (`root`, `admin`, ...)
- Per-IP summary of failed, invalid-user, and accepted logins

## Privacy & ethics

- Runs **100% offline** — your logs never leave your machine
- Only analyse logs from systems you own or are authorised to test
- Demo/sample data in this repo is fictional (documentation IP ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)

## Browser demo

**Live demo:** https://mhjubayerofficial.github.io/log-sentinel/

Paste an auth log or load the fictional sample, set the brute-force
threshold, and analyse. It runs 100% in your browser — nothing is uploaded
or stored. You can also open `index.html` locally.

## Usage

```js
import { analyzeAuthLog } from "./src/analyzer.js";

const result = analyzeAuthLog(logText, { bruteForceThreshold: 5 });
console.log(result.alerts);
```

Example output for `examples/sample-auth.log`:

```text
203.0.113.10 made 6 failed/invalid login attempts (threshold 5)
```

## Run the tests

```bash
npm test
```

## Roadmap

- [x] Browser demo (paste a log, analyse locally)
- [ ] Apache/Nginx access-log mode (404 scanning, suspicious user-agents)
- [ ] Time-window detection (attempts per minute, not just totals)
- [ ] Export a Markdown incident report

## License

MIT
