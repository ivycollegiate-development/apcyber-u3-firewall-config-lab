# Threat Brief & Firewall Requirements

**AP Cybersecurity U3 L15 — Firewall Config Lab**
**Scenario: Chunghwa Telecom (CHT) Perimeter Firewall**

---

## Threat Intelligence (TWCERT/CC Advisory — Oct 2026)

**APT41 (aka Double Dragon, Winnti, Barium)** — China-nexus threat group active since 2012. Recent campaign (Aug-Oct 2026) targeting Taiwan telecommunications sector:

| TTP | MITRE ATT&CK | Observed in Taiwan |
|-----|--------------|-------------------|
| **T1190** Exploit Public-Facing App | Initial Access | Unpatched VPN appliances (FortiOS, Pulse Secure) |
| **T1078** Valid Accounts | Initial Access | Credential stuffing from prior breaches |
| **T1133** External Remote Services | Persistence | Compromised vendor VPN credentials |
| **T1059** Command & Scripting Interpreter | Execution | PowerShell, Bash via SSH |
| **T1021** Remote Services | Lateral Movement | SSH, RDP, SMB |
| **T1071** Application Layer Protocol | C2 | DNS tunneling, HTTPS to cloud providers |
| **T1048** Exfiltration Over Alternative Protocol | Exfiltration | DNS, ICMP, HTTPS to legitimate domains |

**Key IOCs (Indicators of Compromise):**
- **C2 Domains:** `evil-c2.example.com`, `apt41-update.chinacloud.cn`, `telemetry.microsoft-update.org` (typosquatting)
- **IP Ranges:** `42.0.0.0/8` (China Telecom), `175.0.0.0/8` (China Unicom), `203.0.0.0/8` (various CN cloud)
- **ASNs:** AS4134 (China Telecom), AS4837 (China Unicom), AS9808 (China Mobile)
- **Malware Ports:** 4444 (Metasploit), 5555 (ADB), 6666/7777/8888/9999 (custom C2)

---

## Network Architecture (CHT Core)

```
Internet
    │
    ▼
┌─────────────────┐
│  PERIMETER FW   │  ← YOU CONFIGURE THIS
└────────┬────────┘
         │
    ┌────┴────┬─────────────┬──────────────┐
    ▼         ▼             ▼              ▼
┌───────┐ ┌────────┐  ┌──────────┐  ┌──────────┐
│ MGMT  │ │  DNS   │  │  DMZ WEB │  │  INTERNAL│
│ NET   │ │ SERVERS│  │  SERVERS │  │   LAN    │
└───────┘ └────────┘  └──────────┘  └──────────┘
10.0.0.0/24  10.0.0.53/54  10.10.10.0/24  10.20.0.0/16
```

**Zone Details:**

| Zone | Subnet | Purpose | Key Assets |
|------|--------|---------|------------|
| **Management** | 10.0.0.0/24 | Firewall, switch, router mgmt | SSH (22), HTTPS (443) for admin |
| **DNS** | 10.0.0.53, 10.0.0.54 | Authoritative + recursive DNS | UDP/TCP 53 |
| **DMZ Web** | 10.10.10.0/24 | Public-facing web services | HTTP (80), HTTPS (443) |
| **Internal LAN** | 10.20.0.0/16 | Corporate, subscriber mgmt, billing | All internal traffic |

---

## Firewall Requirements

### 1. Management Access (Zero Trust Principle)
- **Only** authorized admin IPs (`ADMIN_IPS` alias) may access SSH (22) and HTTPS (443) on management interfaces.
- **All other** SSH/HTTPS to management zone **blocked and logged**.
- Admin IPs: `203.0.113.10`, `203.0.113.11` (NOC), `198.51.100.5` (SOC jump host).

### 2. DNS Resolution (Split Horizon)
- **Internal clients** → **only** `INTERNAL_DNS` servers (10.0.0.53, 10.0.0.54) on UDP/TCP 53.
- **Block** all outbound DNS to external resolvers (8.8.8.8, 1.1.1.1, etc.) — prevents DNS tunneling.
- **Sinkhole** known malicious domains (`MALICIOUS_DOMAINS` alias) — block and log.

### 3. Web Traffic (DMZ Access)
- **Internal LAN** → **DMZ Web Servers** (10.10.10.0/24) on TCP 80/443 **allowed**.
- **DMZ** → **Internal LAN** **blocked** (no inbound from DMZ).
- **Internet** → **DMZ Web** on TCP 80/443 **allowed** (handled by upstream edge firewall, not this perimeter FW).

### 4. Threat Intelligence Blocking
- **Block** all traffic to/from `MALICIOUS_DOMAINS` (C2 sinkhole).
- **GeoIP Block** high-risk countries: **CN** (China), **KP** (North Korea), **IR** (Iran), **RU** (Russia).
  - *Note: Simulator uses country code matching on destination IP.*
- Log all blocked threat intel matches.

### 5. Insecure Protocol Elimination
- **Block** Telnet (TCP 23) — cleartext credentials.
- **Block** SMB/NetBIOS (TCP 139,445; UDP 137,138) — lateral movement vectors.
- **Block** RDP (TCP 3389) — brute-force target.
- **Block** common malware/C2 ports: TCP 4444, 5555, 6666, 7777, 8888, 9999.

### 6. Default Deny with Logging
- **Implicit deny** all traffic not explicitly allowed.
- **Log** all denied traffic for SOC analysis.

---

## Rule Ordering Principle (Critical)

**Firewall rules are evaluated TOP-DOWN. First match wins.**

```
1. SPECIFIC ALLOWS (most restrictive)
   → Admin SSH from ADMIN_IPS
   → Admin HTTPS from ADMIN_IPS
   → Internal DNS to INTERNAL_DNS
   → LAN → DMZ Web (80/443)

2. THREAT INTEL BLOCKS
   → Malicious domains (sinkhole)
   → GeoIP blocks (CN, KP, IR, RU)

3. INSECURE PROTOCOL BLOCKS
   → SSH (non-admin)
   → Telnet, SMB, RDP
   → Malware ports

4. DEFAULT DENY (catch-all)
   → any any any any block log
```

**Anti-pattern to avoid:**
```
# WRONG — allow any any any any at top
- ["any", "any", "any", "any", "pass", "Allow all", false]
- ["any", "any", "tcp", 22, "block", "Block SSH", true]  # NEVER REACHED
```

---

## Alias Strategy (Maintainability)

| Alias | Type | Why |
|-------|------|-----|
| `ADMIN_IPS` | hosts | Single source of truth for admin access; rotate IPs in one place |
| `MALICIOUS_DOMAINS` | fqdn | TWCERT IOC feed updates → update alias, not 10 rules |
| `INTERNAL_DNS` | hosts | DNS server changes → update alias, not rules |
| `WEB_SERVERS` | network | DMZ subnet changes → update alias, not rules |
| `CN`, `KP`, `IR`, `RU` | geoip | Country-level blocking; easy to add/remove |

**You must define at least 3 aliases and reference them in rules.**

---

## Test Case Specification (32 Cases)

| ID | Source | Dest | Proto | Port | Expected | Description |
|----|--------|------|-------|------|----------|-------------|
| TC-01 | 203.0.113.10 | 10.0.0.1 | tcp | 22 | pass | Admin SSH from NOC-1 |
| TC-02 | 203.0.113.11 | 10.0.0.1 | tcp | 22 | pass | Admin SSH from NOC-2 |
| TC-03 | 198.51.100.5 | 10.0.0.1 | tcp | 22 | pass | Admin SSH from SOC jump |
| TC-04 | 203.0.113.10 | 10.0.0.1 | tcp | 443 | pass | Admin HTTPS from NOC-1 |
| TC-05 | 198.51.100.5 | 10.0.0.1 | tcp | 443 | pass | Admin HTTPS from SOC |
| TC-06 | 10.20.1.100 | 10.0.0.53 | udp | 53 | pass | Internal DNS query (UDP) |
| TC-07 | 10.20.1.100 | 10.0.0.54 | tcp | 53 | pass | Internal DNS zone xfer (TCP) |
| TC-08 | 10.20.1.100 | 10.0.0.53 | tcp | 53 | pass | Internal DNS TCP fallback |
| TC-09 | 10.20.1.50 | 10.10.10.10 | tcp | 80 | pass | LAN → DMZ HTTP |
| TC-10 | 10.20.1.50 | 10.10.10.10 | tcp | 443 | pass | LAN → DMZ HTTPS |
| TC-11 | 10.20.1.51 | 10.10.10.11 | tcp | 80 | pass | LAN → DMZ HTTP (2) |
| TC-12 | 10.20.1.51 | 10.10.10.11 | tcp | 443 | pass | LAN → DMZ HTTPS (2) |
| TC-13 | 10.20.1.100 | evil-c2.example.com | udp | 53 | block | Malicious domain DNS |
| TC-14 | 10.20.1.100 | apt41-update.chinacloud.cn | tcp | 443 | block | Malicious domain HTTPS |
| TC-15 | 10.20.1.100 | telemetry.microsoft-update.org | tcp | 80 | block | Typosquatting domain |
| TC-16 | 10.20.1.100 | evil-c2.example.com | tcp | 443 | block | Malicious domain C2 |
| TC-17 | 10.20.1.100 | 42.1.2.3 | tcp | 443 | block | GeoIP: China (CN) |
| TC-18 | 10.20.1.100 | 175.4.5.6 | tcp | 80 | block | GeoIP: China (CN) |
| TC-19 | 10.20.1.100 | 203.7.8.9 | tcp | 443 | block | GeoIP: North Korea (KP) |
| TC-20 | 10.20.1.100 | 203.10.11.12 | tcp | 443 | block | GeoIP: Iran (IR) |
| TC-21 | 10.20.1.100 | 203.13.14.15 | tcp | 443 | block | GeoIP: Russia (RU) |
| TC-22 | 203.0.113.99 | 10.0.0.1 | tcp | 22 | block | SSH brute force (non-admin) |
| TC-23 | 198.51.100.99 | 10.0.0.1 | tcp | 22 | block | SSH brute force (non-admin) |
| TC-24 | 192.0.2.50 | 10.0.0.1 | tcp | 22 | block | SSH brute force (non-admin) |
| TC-25 | 10.20.1.100 | 10.0.0.1 | tcp | 23 | block | Telnet to mgmt |
| TC-26 | 10.20.1.100 | 10.20.1.50 | tcp | 445 | block | SMB lateral movement |
| TC-27 | 10.20.1.100 | 10.20.1.50 | tcp | 3389 | block | RDP lateral movement |
| TC-28 | 10.20.1.100 | 10.20.1.50 | udp | 137 | block | NetBIOS |
| TC-29 | 10.20.1.100 | 10.20.1.50 | tcp | 4444 | block | Malware port (Metasploit) |
| TC-30 | 10.20.1.100 | 10.20.1.50 | tcp | 5555 | block | Malware port (ADB) |
| TC-31 | 10.20.1.100 | 10.20.1.50 | tcp | 6666 | block | Malware port (C2) |
| TC-32 | 10.20.1.100 | 8.8.8.8 | udp | 53 | block | External DNS (tunnel prevention) |

---

## Deliverable Checklist

- [ ] `firewall_rules.yaml` — Valid YAML, `aliases` (3+), `rules` (ordered correctly)
- [ ] `firewall_results.csv` — 32 rows, all `actual == expected`
- [ ] `RULE_JUSTIFICATION.md` — 300-500 words, covers ordering, aliases, geoIP trade-off

---

## Common Pitfalls

1. **Rule order:** Generic blocks before specific allows = admins locked out.
2. **Missing aliases:** Hardcoded IPs in rules = unmaintainable; auto-fail.
3. **DNS sinkhole not working:** Must block both DNS (53) AND direct IP connections to malicious domains.
4. **GeoIP syntax:** Use country codes (CN, KP, IR, RU) as destination in rules.
5. **Port ranges:** Use `"80,443"` or `"139,445"` for multiple ports; `"1024-65535"` for ranges.
6. **Forgetting log=true** on security-relevant blocks (malicious domains, geoIP, SSH brute force).