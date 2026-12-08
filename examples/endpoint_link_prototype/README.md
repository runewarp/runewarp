# PROTOTYPE (#464): forward mode over a tunnelled Endpoint link

Throwaway. Never merge. The result lives on [#464](https://github.com/runewarp/runewarp/issues/464).

- `relay.rs`: lab Relay. Tunnel WebTransport sessions, link control (`OPEN`/`ACCEPT`/`REJECT`), exact-identity least-active placement, blind link-ID rewriting.
- `endpoint.rs`: lab Endpoint. Caller and destination sides of links on one shared Quinn endpoint, TCP/UDP forwards and Services, per-flow authorization.
- `vsock.rs`: the `LinkCarrier` seam and the virtual `AsyncUdpSocket`.
- `common.rs`: wire constants, TLS (TLS 1.3, X25519MLKEM768 only, SPKI pins), transport configs.
- `bench.rs`: lab backends and probes.
- `lab/`: Docker image, Ruby harness (`lab.rb`) and per-run results under `lab/results/`.

Run (against the active Docker context):

```sh
docker build -f examples/endpoint_link_prototype/lab/Dockerfile -t elp464-lab .
cd examples/endpoint_link_prototype/lab
ruby lab.rb /tmp/elp up
ruby lab.rb /tmp/elp functional
ruby lab.rb /tmp/elp perf all
ruby lab.rb /tmp/elp floor
ruby lab.rb /tmp/elp migrate
ruby lab.rb /tmp/elp restart [reset-key]
ruby lab.rb /tmp/elp failover TERM|KILL
ELP_EXTRA=TUNNEL_BH_COOLDOWN=2 ruby lab.rb /tmp/elp shrink r2c 1340
ruby lab.rb /tmp/elp down
```
