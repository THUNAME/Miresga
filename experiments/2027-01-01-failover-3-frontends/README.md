# Failover with three front-ends, 1 January 2027

This log records failover runs with three front-end servers and 16 KB responses. In each run, one front-end was killed and restarted 12 s later. It adds to the two-front-end runs in [2027-01-01-rerun](../2027-01-01-rerun/README.md#failover).

- [runs.csv](runs.csv): one row per run. Start times are in UTC, where it was already 2 January.
- [timeline.csv](timeline.csv): throughput of every client and front-end in every run, in 0.1 s steps from 8.5 s before the kill to 21.5 s after it.
- [miresga.patch](miresga.patch): the two changes to this repository that the runs used.
- [dperf-resend-timer.patch](dperf-resend-timer.patch): the dperf change for the 0.2 s runs.

## Results

Ranges are over all runs in the column. Throughput is for both clients together, unless a row says otherwise.

| Client resend timer | 2 s (dperf default) | 0.2 s, doubling | 4 s |
|---|---|---|---|
| Runs | s1–s6 | q1–q5 | d1 |
| Before the kill, Gbps | 92.4–93.8 | 93.0–93.8 | 93.4 |
| Lowest 0.1 s after the kill, Gbps | 61.6–63.8 | 61.7–63.5 | 61.6 |
| Time until throughput stayed above 90% of the level before the kill | 2.0 s | 0.2 s | 5.2 s |
| Last packet sent to the killed front-end | 100–106 ms after the kill | 99–107 ms | 102 ms |
| Each remaining front-end, 6–11 s after the kill, Gbps | 47.4–48.6 | 47.7–48.7 | 48.4–48.5 |
| Traffic back on the restarted front-end | 0.89–0.96 s after its restart | 0.87–0.90 s | 0.89 s |
| Lowest 0.1 s in the 2 s after that, Gbps | 86.6–88.9 | 84.9–89.1 | 88.4 |
| Failed connections per run | 0–0.34% | 0–0.28% | 0.05% |

- **The drop after the kill:** the switch kept sending traffic to the killed front-end for about 0.1 s, and requests sent there were lost. Throughput fell by about a third, which is that front-end's share.
- **How long it lasted:** this followed the client's resend timer. The lost requests had to be resent before their connections could continue.
- **Front-ends and clients:** the front-ends received about 3% more than the clients in total, because they also receive the clients' requests and acknowledgements.
- **Failed connections:** in runs with more than ten failures, the failures began before the kill. The exception is d1, where the longer timer also delays when a failure is counted. Three runs (s3, s4 and q2) had 0–3 failures each. We have not found the cause. Over runs q2–q5, the network cards of the clients and front-ends dropped between 7,700 and 23,800 received packets per port.

## Setup

The machines, switch and back-end software were the same as in [2027-01-01-rerun](../2027-01-01-rerun/README.md#setup), with the default back-end settings. The differences were:

- **Front-ends:** three, all on the same machine as the clients. Each had one 100 Gbps port for traffic and another for control messages and state copies, and used 8 packet-processing cores plus 1 main core.
- **Code:** the front-end and the controller's message handling were built from commit 5f9d462. `miresga.patch` contains two fixes:
  - **Back-end agent:** map entries are now removed when a connection is reset. That code was there before but could never run. Without the fix, throughput collapsed in a trial run once client ports were reused.
  - **`generate_config.py`:** a front-end's control traffic now goes to its `client_egress_port` if one is set.
- **Traffic generator:** dperf with the [earlier patch](../2027-01-01-rerun/dperf.patch). The q runs also used `dperf-resend-timer.patch`, with `DPERF_RTO_MS=200`.

## Method

- Each client opened 5,120 new connections per second and sent 66 requests for a 16 KB file on each, 10 ms apart. Each client used 8 cores.
- Responses of this size are not offloaded to the switch, so all of this traffic went through the front-ends.
- The switch program, the agent and the front-ends were restarted before every run.
- Front-end 3 was killed with `SIGKILL` 16 s after both clients had started. In its first 12–14 s, dperf holds extra connections open while it learns which core receives each port's replies.
- Throughput is the bytes received at each network port, read every 2 ms. Times in `timeline.csv` are relative to the kill, and the restart is at 12.0 s.
- In the q runs, dperf first resent a request after 0.2 s and doubled the wait each time. New connection requests were first resent after 1 s. A connection was counted as failed after 8 s, as with the 2 s timer.
- s6 was run after the test setup had been shut down and started again.

Trial runs from setting up the test are not included. They used the original agent, an agent fix that was later replaced, or a kill during the first 14 s, or did not start because of script errors.

## Limits of this run

- The clients and front-ends shared one machine, which other users can also use.
- We always killed front-end 3, and killed a process. We did not test a power or network failure.
- Stopping all three front-ends at the same time made the controller exit with `Failed to send rdma stop message`. This happened after the runs and is not fixed.
- The raw 2 ms samples and program logs are about 26 MB compressed and are not in this repository.
