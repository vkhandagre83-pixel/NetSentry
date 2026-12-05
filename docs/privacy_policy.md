# Privacy policy (lab prototype)

## What NetSentry stores

Selected **network metadata only**:

* timestamps, interface, direction
* source/destination IP, ports, protocol, packet length, TCP flags
* DNS query name (truncated to 512 chars), HTTP `Host` header, TLS SNI
* derived features (counts, rates, uniqueness, interval statistics)
* process identity when socket correlation succeeds (PID, process name)
* alert evidence: which rule fired, observed values, top ports/destinations

## What NetSentry never stores

* packet payload / bodies (`snaplen: 2048` for headers/ClientHello only, `store_payload: false`)
* cookies, `Authorization` headers, form data, credentials
* decrypted TLS content
* keystrokes, screen contents, files

## Retention

* Flows / host samples / health snapshots: purged after
  `privacy.evidence_retention_days` (default **7 days**) by a periodic maintenance task.
* Alerts: kept (they are the audit record) unless you delete the DB.
* Diagnostic PCAP capture is **not implemented** in this phase; the design allows a
  5-minute, explicitly opted-in capture that deletes itself after 24 hours.

## Pseudonymisation option

`privacy.hash_identifiers: true` replaces stored IPs with `h:<sha256-prefix>`.
Note: hashing is applied at the storage layer; detection needs real IPs for socket
correlation, so enable it only if you accept that flows/alerts become harder to pivot on.

## Access

* API binds to `127.0.0.1` by default. Changing `api.host` to `0.0.0.0` exposes it to the
  network — there is **no authentication** in this phase, so don't.
* SQLite file lives in `data/netsentry.db`, readable by your OS user only if the
  filesystem permissions say so.

## Consent

Only capture on networks and hosts you own or are explicitly authorised to monitor.
In a shared lab, tell other users that a sensor is running.
