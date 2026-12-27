# What I got wrong (and how the stack showed me)

These are real. Items 1, 3 and 4 are pinned by a test or a check. Item 2 was found and fixed without a regression test.

1. **I assumed persistent keepalive refreshes the WireGuard handshake. It doesn't.** My first version called the tunnel
   "stale" when the last handshake was older than 30 s. The probe history showed `state=down` with
   `tcp=True rtsp=True`. A working camera was reported dead, flapping every couple of minutes. Persistent keepalive only holds
   the NAT mapping open. WireGuard re-handshakes about every 120 s and a session lives up to 180 s. So a *healthy*
   tunnel's handshake age cycles from 0 to roughly 3 minutes. The monitor now decides whether the tunnel works by sending
   a packet through it (a ping). It reports the handshake age as information only. Regression test:
   `test_a_healthy_tunnel_with_an_old_handshake_is_still_up`.
2. **Three smaller finds**, fixed without a regression test: the monitor's `INFO` logs were silently dropped, `asyncmy` has no Python 3.13 wheel (I switched to `aiomysql`), and SQLAlchemy's pool pre-ping crashed with that driver pair (the hub pins 2.1 now). More in [`DEBUGGING.md`](../DEBUGGING.md).
3. **The first end-to-end run failed 4 of 15 checks** (an observation from that day, no output saved). Two were my test or image bugs: the hub image had no `ping`, and the
   WebRTC page answers `302` before `200`. The other two came from the wrong model in item 1 (the recovery check and the
   "tunnel still fresh" check).
4. **A closed-port unit test passed on Linux and failed on Windows.** Windows keeps retrying SYNs to a closed local
   port for about 2 s, so it looks like a timeout. The test is skipped on Windows with the reason written next to it.
