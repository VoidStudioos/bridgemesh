# Void Tunnel

An open-source (MIT) **Go + pure-Rust (`rust/`)** tunnel control plane and multi-cover dataplane for **Iran ⇄ Foreign** reverse/direct tunnels, Route Matrix Workbench UI, sequential priority benchmarks, and multi-region outbounds.

## Why BridgeMesh?
- **100% Open Source (MIT):** No proprietary locks, no license servers, no 14-day checks.
- **Unified Driver Architecture:** Manage `Backhaul`, `Rathole`, `NodePass`, `WatTunnel`, and `Paqet` configs from one place.
- **One-Line Pairing (`bm1_`):** Signed HMAC-SHA256 pairing bundle for instant hub/spoke setup.
- **Smart Auto-Failover:** TCP latency probes with a 1.5x hysteresis threshold to prevent flapping.
- **Outbound / Multi-Region Support:** Built-in templates for `PsiRoute`, `regionhop`, `vps-psiphon`, and `Direct`.

## Quick Start
```bash
go build -o bridgemesh ./cmd/bridgemesh
./bridgemesh serve -listen :7788
```

## CLI
```bash
bridgemesh drivers
bridgemesh pair -hub 1.2.3.4 -driver backhaul -transport tcpmux -port 3080
bridgemesh apply-bundle -bundle bm1_...
```
