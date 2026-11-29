# sov-client

Minimalist **BFF + Live SSE Factory Floor GUI & CLI** for SovereignWorks.

- **Single BFF Gateway** (no browser-direct MCP mesh): strict Host DNS-rebinding guard (`421`), 64 KiB JSON body cap (`413`), IPv4 + IPv6 loopback/Tailscale support, wildcard bind rejection.
- **Real-Time SSE (`/events`)**: CloudEvents v1.0 envelopes with monotonic cursor + `Last-Event-ID` replay + snapshot fallback.
- **Host-Owned HMAC-SHA256 Approvals**: content-bound signatures for scheduling sprints, pausing/resuming the circuit breaker, and promoting Tier-2 proposals.
- **Zero External Runtime Dependencies**: Python 3.12 stdlib + Docker-ready Linux container.
