# Miresga re-run, 1 January 2027

This log records a new run of Miresga on 1 January 2027. It covers throughput, latency and failover.

Every throughput and latency run is in [results.csv](results.csv), and every failover run is in [failover.csv](failover.csv).

## Results

Each value is the mean of five runs ± the sample standard deviation.

### Throughput

Both clients together. Throughput is requests per second × response body size.

| Size | Default, req/s | Default, Gbps | Tuned, req/s | Tuned, Gbps |
|---|---|---|---|---|
| 1KB | 2,619,045 | 21.46 ± 0.14 | 2,809,442 | 23.01 ± 0.03 |
| 4KB | 1,760,658 | 57.69 ± 2.29 | 1,897,236 | 62.17 ± 0.23 |
| 16KB | 782,041 | 102.50 ± 1.32 | 747,542 | 97.98 ± 1.19 |
| 64KB | 349,264 | 183.11 ± 1.26 | 345,163 | 180.97 ± 0.56 |
| 256KB | 80,315 | 168.43 ± 1.15 | 82,063 | 172.10 ± 0.68 |
| 1MB | 20,783 | 174.34 ± 3.10 | 21,292 | 178.61 ± 3.03 |
| 4MB | 4,804 | 161.21 ± 1.47 | 5,189 | 174.10 ± 1.27 |
| 8MB | 2,593 | 174.04 ± 1.00 | 2,646 | 177.54 ± 1.40 |

### Latency (µs)

Time from sending a request to receiving the whole response, for single requests on new connections while the other client generates load. Each run times about 1,200 requests (1,196 in one run). The client's TCP handshake with the switch is not included.

| Size | Default P50 | Default P90 | Tuned P50 | Tuned P90 |
|---|---|---|---|---|
| 1KB | 98.7 ± 4.1 | 158.0 ± 6.6 | 92.5 ± 1.3 | 155.6 ± 4.2 |
| 4KB | 113.8 ± 5.3 | 179.9 ± 7.4 | 115.1 ± 3.2 | 187.7 ± 3.5 |
| 16KB | 123.5 ± 2.8 | 157.4 ± 5.1 | 110.4 ± 1.5 | 153.4 ± 2.6 |
| 64KB | 189.7 ± 3.2 | 266.9 ± 2.7 | 174.5 ± 4.3 | 268.3 ± 6.3 |
| 256KB | 401 ± 8 | 555 ± 14 | 360 ± 8 | 511 ± 16 |
| 1MB | 1164 ± 17 | 1573 ± 15 | 846 ± 20 | 1125 ± 19 |
| 4MB | 3460 ± 87 | 4453 ± 83 | 2909 ± 66 | 3582 ± 71 |
| 8MB | 5948 ± 124 | 7333 ± 183 | 5357 ± 72 | 6468 ± 227 |

### Back-end load during the throughput runs

Retransmitted segments per run, and busy CPU cores, for the two back ends together.

| Size | Default: retransmits | Default: busy cores | Tuned: retransmits | Tuned: busy cores |
|---|---|---|---|---|
| 1KB | 0 | 38.3 | 0 | 29.8 |
| 4KB | 4 | 40.5 | 0 | 28.0 |
| 16KB | 0 | 19.5 | 0 | 15.3 |
| 64KB | 868 | 19.6 | 621 | 15.4 |
| 256KB | 392 | 19.5 | 155 | 18.2 |
| 1MB | 676 | 12.9 | 437 | 11.9 |
| 4MB | 132 | 16.7 | 66 | 12.5 |
| 8MB | 35 | 17.2 | 45 | 13.1 |

## Setup

Two clients, two front-end servers and two back-end servers, each on its own 100 Gbps port. They ran on two physical machines, not six.

| Part | Details |
|---|---|
| Switch | Intel Tofino, SDE 9.4.0 |
| Clients and front-ends | One machine: 2 × AMD EPYC 7763, ConnectX-6, Ubuntu 26.04.1, kernel 7.0.0-48, DOCA 3.5.0, DPDK 26.03. Each front-end used 8 packet-processing cores plus 1 main core. |
| Back ends | One machine: 2 × Intel Xeon Gold 6538Y+, 256 GB, ConnectX-6, Ubuntu 24.04.4, kernel 6.8.0-90. Two Nginx 1.24.0 instances, 16 pinned workers each, files served from memory, MTU 1500. |
| Traffic generator | dperf at commit 69998e5, with [dperf.patch](dperf.patch) applied. dperf is licensed under Apache-2.0. |

### Code

- **Front-end:** commit c2509eb of this repository plus three fixes: the field order of the offload message, a stale pointer to the offload queue's producer token, and a use-after-free when a flow is removed. Without the token fix, the front-end crashed in our tests once offloading started. The [failover test](#failover) led to two more fixes.
- **Switch:** same data plane and controller sources as this repository, with `MAX_BATCH_SIZE` set to 256 instead of 64 and a modified CMake file.
- **Agent:** same source with `DEBUG` turned off, loaded with `bpftool` and `tc` instead of `xdp_loader`.
- **Rules:** requests are routed by URL path. Responses of 64 KB and larger are offloaded to the switch.

## Method

- Five rounds per setting. Each round ran all eight sizes for throughput, then all eight for latency. The agent was reloaded before every round.
- Throughput runs lasted 8 s. The first two seconds and the last one were left out.
- In latency runs, client 0 generated load and client 1 sent 300 single requests per second (100 per second for 4 MB and 8 MB), with a 128 KB receive window. The first two seconds were left out.
- The load for each size was chosen beforehand in a short sweep, and was the same for both settings:

| Size | Connections per client | Client cores | Receive window |
|---|---|---|---|
| 1KB | 128 | 8 | 128 KB |
| 4KB | 128 | 8 | 128 KB |
| 16KB | 32 | 8 | 128 KB |
| 64KB | 32 | 6 | 64 KB |
| 256KB | 24 | 4 | 48 KB |
| 1MB | 16 | 4 | 64 KB |
| 4MB | 16 | 4 | 48 KB |
| 8MB | 16 | 4 | 48 KB |

**Default** means the stock Ubuntu kernel settings on the back ends. **Tuned** changes only the back ends:

- `net.ipv4.tcp_slow_start_after_idle=0`, `net.ipv4.tcp_no_metrics_save=1`, `net.ipv4.tcp_wmem="4096 262144 16777216"`
- 16 NIC queues per port instead of 63, with interrupts and transmit queues pinned to the Nginx cores
- NIC rings of 8192 entries instead of 1024
- CPU frequency governor `performance` instead of `powersave`

## Failover

Both clients opened new connections at a fixed rate and sent three requests on each, for about 50 Gbps per client. After 10 s we killed one front-end process with `SIGKILL`, alternating which one. Throughput comes from the clients' port counters, read about every 1 ms.

With the code used above, the surviving front-end also crashed in 2 of 16 kills, and traffic stayed at zero for the rest of the run. We fixed two bugs:

- **Crash of the surviving front-end:** it freed the sync state of the failed front-end while its packet threads could still be using it. We have no crash trace from the two failed runs. In a separate stress test of this code, the old version crashed 20 of 20 times and the fixed version 0 of 61.
- **Lost control messages:** the switch controller and the front-ends treated every TCP read as exactly one message. At about 4,000 new connections per second, messages were merged or split, so offload updates were lost and the controller tried to remove front-ends that did not exist.

With both fixes, there was no crash in 26 kills.

| | Before the fixes | After the fixes | After the fixes, more connections |
|---|---|---|---|
| File size | 8MB | 8MB | 1MB |
| New connections per second, both clients | 496 | 496 | 4,000 |
| Kills | 8 | 20 | 6 |
| Surviving front-end crashed | 1 | 0 | 0 |
| Throughput before the kill, Gbps | 100–101 | 100–101 | 105 |
| Lowest 0.1 s after the kill, Gbps | 55.5–70.5 | 57.5–86.8 | 58.4–60.5 |
| Time until throughput stayed above 90 Gbps | 0.2–0.3 s | 0.1–0.3 s | 0.2 s |
| Last packet sent to the killed front-end | 35–58 ms after the kill | 40–63 ms | 74–81 ms |
| Failed connections | 0.04–0.56% | 0–0.20% | 0.04–0.22% |

The ranges below the crash count cover the runs in which the surviving front-end stayed up. These runs are in failover.csv but not in the table:

- **Five kills before the fixes**, including the other crash. They came within 10 minutes of an earlier kill, while Nginx still held dead connections from it on the same client ports. This stopped new connections for 0.1–0.2 s just before the kill. We cleared these connections before every later run.
- **Three kills before the fixes with longer connections**, 30 requests over about 3 s. None of their 3,024 connections failed. Front-ends copy their state to each other every 100 ms, so the connections that fail are probably too new to have been copied.

The ranges in the last column also leave out one run in which a client started late.

## Limits of this run

- At 1 KB and 4 KB, the Nginx cores were close to fully busy, so the back ends limited throughput.
- At 64 KB and above, the clients dropped a small number of segments in most runs, so the traffic generators may have been part of the limit.
- Latency was measured with one client generating load, so the background load was lower than in the throughput runs. It depends on the connection counts and windows above.
- The client and front-end machine was shared with other users, and their load was not monitored during the tests.
- The agent does not remove map entries when a client resets a connection. We reloaded it between rounds to avoid stale entries.
- The failover test used two front-ends and at most 4,000 new connections per second. We killed a process, and did not test a power or network failure.
- dperf waits 2 s before it resends a request, longer than a normal Linux client. This affects how long an interrupted request takes.
- An earlier default-settings batch was discarded because a script error stopped most of its tests from running.
