# Does post-quantum TLS feel slower?

Key exchange: no. Certificates: one extra round trip, unless the server is tuned for them.

Measured by [`benchmarks/network.py`](../benchmarks/network.py) in [this workflow](../.github/workflows/network.yml): real TLS 1.3 with OpenSSL 3.5.10 over the Linux kernel's TCP, with `netem` adding delay and loss. The clock runs from opening the TCP connection to the client finishing TLS. The server sends a leaf and an intermediate certificate, as websites do. 400 handshakes per cell, 2026-12-23.

Median / 95th percentile, in milliseconds:

| Handshake | Client sends (B) | Server sends (B) | 20 ms round trip | 100 ms | 100 ms, 1% loss | 100 ms, 3% loss |
|---|---|---|---|---|---|---|
| Classical (X25519, ECDSA) | 324 | 1,160 | 41 / 42 | 202 / 204 | 202 / 204 | 201 / 1215 |
| Hybrid key (X25519MLKEM768, ECDSA) | 1,500 | 2,251 | 41 / 42 | 202 / 204 | 202 / 204 | 201 / 1214 |
| Hybrid key + ML-DSA-65 certificates | 1,500 | 15,737 | 61 / 64 | 302 / 305 | 301 / 605 | 301 / 1319 |
| ML-KEM-1024 + ML-DSA-87 certificates | 1,852 | 21,419 | 62 / 65 | 303 / 306 | 302 / 528 | 302 / 1014 |

## Why certificates cost a round trip

A new TCP connection may send only about ten packets (roughly 14.5 kB) before it hears back. A post-quantum certificate chain is larger than that, so the server stops and waits.

The first version of this benchmark appeared to disprove that: allowing 30 packets changed nothing. The cause was a second limit. Without `TCP_NODELAY`, TCP also holds back the last, partly filled packet until earlier ones are acknowledged. Removing both limits removes the round trip; removing one does not:

| 100 ms round trip | First burst 10, `TCP_NODELAY` | First burst 30, no `TCP_NODELAY` | First burst 30, `TCP_NODELAY` |
|---|---|---|---|
| Classical | 202 | 202 | 202 |
| Hybrid key + ML-DSA-65 certificates | 302 | 302 | **202** |
| ML-KEM-1024 + ML-DSA-87 certificates | 303 | 302 | **202** |

## What follows

- **Hybrid key exchange can be switched on now.** On these networks it costs about 2.3 kB and no measurable time.
- **Post-quantum certificates need planning.** Shorter chains, a larger initial window, or leaving out certificates the client already has.
- **On lossy links, compare medians.** The 95th percentiles at 3% loss are dominated by TCP's one-second retry when the very first packet is lost, which hits every row alike and moves between runs.

## Limits

Loopback with emulated delay, not the internet: no bandwidth limit, no middleboxes, and random rather than bursty loss. Session resumption, which skips certificates, is not measured.
