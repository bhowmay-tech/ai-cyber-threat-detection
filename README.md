# AI-Powered Cyber Threat Detection Platform

![AI-Powered Cyber Threat Detection Platform Preview](./assets/preview.svg)

> **Cybersecurity AI (MAJOR PROJECT 08)** · Part of the [BHOWMAVERSE](https://github.com/bhowmay-tech/bhowmaverse) Project Ecosystem by **Gagan Sai Sarva Bhowma**.

## Problem Statement

High-volume web server logs bury active intrusion attempts across thousands of benign HTTP requests.

## Solution

Parses HTTP/auth log entries, matches OWASP attack signatures (SQLi, XSS, traversal, command injection), detects per-IP brute-force spikes, assigns severity risk scores, and produces actionable remediation playbooks.

## Key Features

- OWASP signature detectors (SQLi, XSS, Path Traversal, RCE)
- Per-IP failed-auth brute-force spike detection
- Severity scoring (Critical / High / Medium / Low)
- Automated containment playbook recommendations
- Sample mixed attack/normal log analyzer UI

## Architecture

```mermaid
flowchart LR
  UI["Interactive Web UI (HTML/CSS/JS)"] --> API["Node.js REST API (server.mjs)"]
  API --> ENGINE["Core Engine (src/engine.mjs)"]
  ENGINE --> DEMO["Deterministic Local Demo / Algorithmic Mode"]
  ENGINE -. Optional env key .-> EXT["External AI API (Optional)"]
```

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for module responsibilities and extension points.

## Tech Stack

- **Node.js**
- **SIEM Log Analytics**
- **OWASP Detectors**
- **REST API**
- **HTML/CSS/JS**

## Getting Started

### Prerequisites
- Node.js **18+** (zero external npm install required — runs natively using Node built-ins)

### Installation & Run

```bash
git clone https://github.com/bhowmay-tech/ai-cyber-threat-detection.git
cd ai-cyber-threat-detection
cp .env.example .env   # optional — demo/algorithmic mode works out of the box
npm start
```

Open **http://localhost:4208** in your browser.

### Run Automated Tests

```bash
npm test
```

## Environment Variables (Optional)

| Variable | Description | Default |
|---|---|---|
| `PORT` | HTTP server port | `4208` |
| `AI_API_KEY` | Optional external AI API key for enhanced synthesis | _(not set — local engine active)_ |

> Never commit `.env` files or API keys.

## License

MIT License — see [LICENSE](./LICENSE).
