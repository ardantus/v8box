# V8Box Production Closure — External Blockers & Prerequisites

| ID | Milestone | Blocker | Impact | Mitigation / Status |
| --- | --- | --- | --- | --- |
| B01 | M08 / M11 | Docker / Podman daemon not available on host | Standard Compose CI (`docker compose`) and live container runner cannot be executed locally. | Lite profile and isolated process tests run directly; container runner cleanly reports `NOT_CONFIGURED` when daemon is absent. |
| B02 | M08 / M11 | Chromium / Playwright browser binary not installed | Headless browser rendering and Playwright E2E cannot run without Chromium binary. | HTTP Fetch runner clearly labeled; HTTP-level UI/DOM regression tests verify all routes and mutations; Playwright spec provided for environments with Chromium. |
| B03 | M05 / M09 | No external AI provider API keys or Cloudflare API token in environment | External live smoke tests (OpenAI, Anthropic, Gemini, Cloudflare live account) cannot be verified. | Marked `NOT_VERIFIED` for external live calls; local disposable HTTP upstream and contract tests verify full protocol, streaming, retries, and fallbacks. |
