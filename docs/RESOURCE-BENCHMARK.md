# V8Box Resource Usage Benchmark (M22)
> Historical baseline only: these numbers were recorded on the earlier Deno 1.40 stack, not on 0.2.1-dev. Remeasure Lite and Standard before claiming current resource targets.

**Measured Date:** 2026-12-26  
**Host:** Linux Rootless Docker `29.8.0` (31.23 GiB host RAM)  
**Profile Measured:** Standard (5 containers: `v8box-server`, `v8box-caddy`, `v8box-libsql`, `v8box-valkey`, `v8box-seaweedfs`)

## Live Idle Container Measurements (`docker stats --no-stream`)

| Container | Idle CPU % | Idle RAM |
| --- | --- | --- |
| `v8box-server` (Deno 1.40) | 0.01% | 72.09 MiB |
| `v8box-seaweedfs` (S3) | 0.77% | 66.54 MiB |
| `v8box-caddy` (Reverse Proxy) | 0.00% | 10.19 MiB |
| `v8box-libsql` (SQLite/LibSQL) | 0.03% | 10.07 MiB |
| `v8box-valkey` (Cache) | 0.47% | 4.00 MiB |
| **Total Standard Stack** | **~1.28%** | **~162.89 MiB** |

## Summary

- Total idle memory footprint for the full 5-container Standard stack is **~163 MiB**, comfortably within the 2 GB Lite / 4 GB Standard homelab and small-VPS targets.
- Restart time for `v8box-server` is ~2.5 seconds.
