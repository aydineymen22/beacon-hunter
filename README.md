# P2 — Beacon Hunter (C2 Periodicity & Jitter Analyzer)

A lightweight, from-scratch Python threat-hunting tool that parses **Zeek `conn.log`** (TSV or JSON) and scores `(source -> destination:port)` pairs for **Command-and-Control (C2) beaconing** using median-based timing regularity, connection volume, and payload-size consistency—plus optional **Shannon entropy** checks over `dns.log` for DGA detection.

> **Why build this from scratch?** Signature IDS rules (like Suricata) catch known payloads, whereas **NDR** platforms (Vectra AI, ExtraHop RevealX, RITA/AC-Hunter) catch *behavioral* patterns on network metadata—even when traffic is encrypted. This project implements the core behavioral scoring math from first principles and documents real-world false positives and tuning trade-offs.

---

## How Beacon Detection Works

Malware implants periodically "phone home" to a C2 server to ask for tasks. On the wire, that leaves three measurable signals in Zeek connection metadata:

1. **Regularity (60% weight):** Inter-arrival gaps (`np.diff(ts)`) cluster tightly around a median period. Jitter is measured with **MAD / median** (`median(|gaps - median|) / median`) instead of mean/std so a single missed check-in doesn't hide a real beacon.
2. **Volume (20% weight):** Enough repeated connections to be statistically meaningful (`min(conns / 50, 1.0)`).
3. **Payload Consistency (20% weight):** C2 check-ins with no new tasks return near-identical response sizes (`1 - min(resp_bytes_cv, 1.0)`).

```text
score = 0.6 * max(0, 1 - jitter)
      + 0.2 * min(conns / 50, 1.0)
      + 0.2 * max(0, 1 - min(bytes_cv, 1.0))
```

---

## Lab Setup & Traffic Generation

- **Victim (`192.168.234.131`):** Windows VM running two simultaneous PowerShell loops:
  - **Beacon (`:8080`):** 36 requests to `/page1` every 18–22s (20s period ± ~10% jitter), `-DisableKeepAlive` so each check-in opens a new TCP session.
  - **Normal browsing noise (`:8081`):** 25 requests to random-sized pages (`/page1`–`/page25`) with random 2–50s pauses.
- **Sensor / Listener (`192.168.234.128`):** Kali Linux hosting both HTTP listeners, capturing with `tcpdump`, and generating `conn.log` / `dns.log` via **Zeek 9.0.2** (`zeek -C -r capture.pcap`).

---

## Results

```bash
python3 beacon_hunter.py sample/conn.log --plot docs/gaps.png
```

```text
            src             dst dport  conns  every_s  jitter  bytes_cv  score
192.168.234.131 192.168.234.128  8080     36     21.6   0.069     0.000  0.903
192.168.234.131   192.168.234.2   137      9    120.0   0.000     0.000  0.836
192.168.234.131  150.171.109.50   443     24      0.2   0.276     0.427  0.645
192.168.234.131 192.168.234.128  8081     25     26.1   0.361     0.551  0.573
192.168.234.131     224.0.0.251  5353      8    101.1   0.712     0.000  0.405
192.168.234.131     2.17.224.32   443     16      6.3   0.989     0.035  0.264
192.168.234.131   194.36.32.201    80     36      4.9   0.886     2.192  0.213
192.168.234.131   192.168.234.2    53     85      0.8   0.999     1.316  0.200
192.168.234.131 172.215.188.225   443     12      4.6   0.939     0.900  0.104

2 likely beacon(s) at score >= 0.8
  BEACON? 192.168.234.131 -> 192.168.234.128:8080  every ~21.6s, jitter 0.069, 36 connections
  BEACON? 192.168.234.131 -> 192.168.234.2:137  every ~120.0s, jitter 0.0, 9 connections
```

![Inter-arrival gap histograms for the top 3 scored connection pairs](docs/gaps.png)

### Key Findings & Real-World SOC Analysis

1. **True Positive — Simulated C2 Beacon (`:8080`, score `0.903`):** Ranked #1 with tight inter-arrival clustering (`21.6s` median, `0.069` jitter) and identical payload sizes (`bytes_cv = 0.000`). Two minor VM scheduling outliers at ~28–29s did not degrade the score because jitter is median-based.
2. **Noise Rejected (`:8081`, score `0.573`):** Human-like browsing against the *exact same server* scored well below the `0.8` threshold due to irregular gaps (`jitter = 0.361`) and varying page sizes (`bytes_cv = 0.551`).
3. **Real-World False Positive — NetBIOS Heartbeat (`192.168.234.2:137`, score `0.836`):** Windows naturally polled the VMware NAT gateway over UDP/137 (NetBIOS Name Service) every exact `120.0s` (`jitter = 0.000`). This demonstrates a core SOC reality: **periodicity alone is not proof of malware**. Production beacon hunters pair timing scores with protocol/infrastructure allowlists (e.g., excluding internal gateway NetBIOS/137, NTP/123, mDNS/5353).
4. **Bursty HTTPS Traffic (`150.171.109.50:443`, score `0.645`):** Legitimate Windows background HTTPS traffic opened rapid parallel connections (`every_s = 0.2s`) with varying payload sizes (`bytes_cv = 0.427`), staying safely below the alert line.

---

## Threshold & Sample-Size Tuning

Testing boundary conditions exposed the classic detection-engineering trade-off between **False Negatives** and **False Positives**:

| Flag | Result | Lesson |
|---|---|---|
| `--alert 0.95` | `0` beacons flagged | **False Negative:** Too strict—missed the real `0.903` C2 beacon. |
| `--min-conns 3` | `3` beacons flagged (added `72.145.35.105:443`, score `0.804`, `3` conns) | **False Positive:** With only 3 connections (2 gaps), two coincidentally similar intervals (~363s) produced a misleading `0.014` jitter. A minimum sample floor (`>= 8`) is essential. |
| `--dns sample/dns.log` | Top entropy: `displaycatalog-caching.bigcatalog-frontdoor-prod.commerce.microsoft.com` (`4.057`) | **DGA False Positive:** Long legitimate cloud/CDN FQDNs naturally have high Shannon entropy. Production DGA scoring must extract only the registrable domain (SLD) and exclude trusted root domains. |

---

## Usage

```bash
pip install -r requirements.txt

# Basic run
python3 beacon_hunter.py sample/conn.log

# Custom threshold, minimum connections, DGA check, and gap histogram
python3 beacon_hunter.py sample/conn.log --min-conns 8 --alert 0.8 --dns sample/dns.log --plot docs/gaps.png
```

---

## Honest Limitations & Future Work

- **High jitter evasion:** Heavy random jitter (~35–50%+) lowers regularity below the `0.8` threshold, showing the ceiling of timing-only detection.
- **Low-and-slow beacons:** Implants checking in only a few times per day require 24h+ captures rather than a short window.
- **Future improvements:**
  - Add a configurable allowlist for benign periodic infrastructure protocols (`UDP/137`, `UDP/123`, `UDP/5353`).
  - Score DGA entropy on the registrable domain (SLD) rather than the full FQDN.
  - Enrich destination IPs with threat intelligence (MISP / VirusTotal) and TLS JA3/JA4 fingerprints.
  - Emit JSON alerts into **Wazuh** so high beacon scores correlate with endpoint Sysmon events (connecting P2 to P1).

---

## ATT&CK Mapping

- **TA0011 — Command and Control:** [T1071 Application Layer Protocol](https://attack.mitre.org/techniques/T1071/), [T1568.002 Domain Generation Algorithms](https://attack.mitre.org/techniques/T1568/002/)
