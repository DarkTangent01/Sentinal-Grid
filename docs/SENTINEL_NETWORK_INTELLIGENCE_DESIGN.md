# Sentinel traffic observability: network intelligence design

How Sentinel turns flow telemetry into statements about the network, and the limits it keeps. Everything here is
derived from flow records (NetFlow v5 / v9, IPFIX, sFlow) plus configured networks, inventory, DNS logs and firewall
logs. Sentinel does **not** inspect payloads, decrypt TLS, or invent data a flow does not carry.

## 1. Normalisation rules

| Concern | Rule |
|---|---|
| Sampling | Bytes and packets are scaled once, at decode, by the rate the exporter states (header, record, or its sampler options record). A record seen before any rate information is stored as `sampling = 1`. Anything with `sampling > 1` is labelled an estimate in the API (`estimated`, `sampled_bytes`) and UI. |
| sFlow | One sample = `rate` packets of `frame length` bytes. The `flows` metric counts samples, not connections. |
| Time | `ts` = flow end, `flow_start` = flow start when exported; implausible exporter clocks (> 5 min ahead, > 1 day behind) fall back to export time. A flow is counted in the bucket of its end; minute-level rates from long flows are therefore approximate (documented, not smoothed). |
| ICMP | Type / code from dedicated fields, the sFlow header, or the v5 / v9 `dst_port` encoding (type × 256 + code); ports are always 0, so an ICMP message is never mistaken for a service port. |
| DSCP | Stored as the ToS byte; shown as the DSCP name (EF, AF41, CS6 …). |
| Fragments / IPv6 extension headers | Non-first fragments have no transport header: ports 0. IPv6 hop-by-hop, routing, destination-options and fragment headers are walked before reading ports. |
| Direction | Exporter direction (ingress / egress) is stored; network direction (`east_west`, `outbound`, `inbound`, `transit`) comes from configured networks. |
| Duplicates | The same conversation seen by several exporters is collapsed (max across exporters) when dedup is on. Ingress + egress export on one exporter is visible through `flow_dir`; collapsing it is a later, opt-in setting. |
| Identity | An IP is not a device. Names / MACs / users come from switch MAC tables, wireless clients, TACACS and sFlow MACs at the time of the flow, and are shown as observations with their source. |

## 2. Classification confidence

| Level | Evidence |
|---|---|
| confirmed | firewall application control identified the session, or sampled packet bytes prove the protocol (QUIC long header, TLS record, HTTP/1.x line, SSH banner) |
| high | the server address was resolved from a DNS name matching a domain signature, and the address is not shared by many unrelated names (CDN) |
| probable | the server address belongs to a provider's network (ASN); the application inside is not known |
| port-based | protocol / port matches a registry entry only; ambiguous ports (UDP/443, 8080, media ranges) are labelled "(possible)" |
| unknown | no evidence |

No label claims DPI. TCP analytics come from flow flags (cumulative per flow), not from packet retransmission analysis.

## 3. Host classification (Priority 2)

internal / external by configured networks (private ranges when none configured); plus address class derived from the
address itself: private, public, link-local, loopback, multicast, broadcast, reserved / documentation, and
"infrastructure" when the address belongs to an inventory device. Unknown stays unknown.

## 4. Detection principles

- Every detection names its evidence (flows, counts, peers, windows) and the threshold it crossed.
- Baselines (hour-of-day median and MAD over 14 days) are required before "anomalous" is used.
- One weak indicator never declares an attack: scans need a count of distinct targets over a window, DNS tunnelling
  needs volume and name-shape indicators, beaconing (Priority 4) needs regular intervals over many periods.
- Every rule is configurable (enable, severity, thresholds, allow lists) and can be suppressed per host / destination.

## 5. Interface utilisation

Utilisation is computed only from SNMP counters with a known interface speed; flow data alone never yields a
utilisation percentage.
