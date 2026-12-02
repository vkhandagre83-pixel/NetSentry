# Threat model

## Scope

NetSentry monitors **one host** and the traffic visible on one of its interfaces.
It is a detection sensor, not an inline IPS. In the current phase it never blocks
anything.

## Assumed adversary capabilities (in scope)

| Technique | Observable signal | Detection today |
|---|---|---|
| Port scanning (SYN/UDP) | many distinct destination ports in a short window | `NS-RECON-001/002` |
| Host discovery | ICMP to many hosts | `NS-RECON-003` |
| Credential brute force | repeated SYNs to one auth port | `NS-RECON-004` |
| C2 beaconing | regular connection intervals, small payloads | `NS-C2-001` |
| DNS tunnelling | long, unique, high-entropy query names | `NS-DNS-001/002` |
| Data exfiltration | large outbound volume to few destinations | `NS-EXFIL-001` |
| Lateral movement | admin-share ports across many internal hosts | `NS-LATERAL-001` |
| Flood / DoS | packet volume per destination | `NS-DOS-001` |
| Novel / unknown behaviour | deviation from learned baseline | Isolation Forest (`NS-ANOM-001`) |

## Explicitly out of scope

* **Encrypted content inspection.** HTTPS/TLS is never decrypted; only SNI is read.
* **Payload-based signatures** (e.g. exploit strings, malware hashes) — payload is not stored.
* **Memory / kernel-level attacks**, file integrity, registry persistence.
* **Multi-host correlation.** One sensor sees one vantage point; east-west traffic that
  never touches this host is invisible.
* **IPv6 fragmentation evasion** and other low-level evasion research.

## Trust assumptions / attacker could

1. **Evade by staying under thresholds** (slow scans, jittered beacons). This is a
   detection-design trade-off, tunable in `config/detection_rules.yaml`.
2. **Poison the baseline** by running noisy traffic during warm-up, making later
   malicious behaviour look normal. Mitigation: retrain window and manual review of
   baseline period.
3. **Spoof source IPs**, which makes IP-entity alerts point at the wrong host and can
   trigger false positives. Process-entity detection is not spoofable.
4. **Tamper with the SQLite DB** if they have local write access. NetSentry assumes the
   host itself is trusted during monitoring.

## Non-goals in this repo

No exploitation, no attack automation against third parties. The attack generator
phase will produce **lab-labelled traffic only** against assets you own.
