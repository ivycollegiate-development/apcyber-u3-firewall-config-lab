# apcyber-u3-firewall-config-lab — Firewall Configuration Lab

AP Cybersecurity Unit 3, Lesson 15. A browser-based firewall simulator where you write and test firewall rules.

**You do not write the simulator.** The firewall engine is provided in `firewall_sim.py`. You define your rules in `firewall_rules.yaml`, run the simulator against a suite of test traffic, then analyze the results and write your rule logic justification.

## The Scenario

You are a firewall administrator for **Chunghwa Telecom (CHT) — Taiwan's largest telecommunications provider**. You manage the perimeter firewall protecting CHT's core network serving 10M+ mobile subscribers and enterprise customers.

Recent threat intelligence from TWCERT/CC indicates **APT41** (China-nexus) is actively targeting Taiwan telecom infrastructure using:
- Compromised IoT devices as proxies
- SSH brute-force against management interfaces
- DNS tunneling for C2 exfiltration
- Malicious domains hosted on legitimate cloud providers

You must configure the firewall to block these threats while maintaining legitimate service availability.

## Your Job

1. **Fork** this repo to your account.
2. Open it in VS Code — a Codespace from the repo page, or on the class server at `vscode.ivycollegiate.org` (log in with your school account). `git pull` first, always.
3. Read the **threat brief & requirements** (`THREAT_BRIEF.md`) — this is your spec.
4. Edit `firewall_rules.yaml` to define your firewall rule set.
5. Run the simulator in the **terminal panel**:

   ```bash
   python3 firewall_sim.py
   ```

   The environment has Python 3.11 with **pyyaml** preinstalled. Do not edit the simulator script.
6. The simulator tests your rules against **32 test cases** (malicious + legitimate traffic) and writes **`firewall_results.csv`** — your graded deliverable.
7. **Read your own output.** For each test that FAILS (blocked legitimate or allowed malicious), fix your rules and re-run.
8. Commit `firewall_results.csv` and your final `firewall_rules.yaml`.
9. Write a **rule logic justification** (`RULE_JUSTIFICATION.md`) explaining your rule ordering, alias usage, and one trade-off.

## The Rule Schema (`firewall_rules.yaml`)

```yaml
# Aliases (reusable IP/group definitions)
aliases:
  - name: "ADMIN_IPS"
    type: "hosts"
    description: "Authorized admin workstations"
    values:
      - "203.0.113.10"   # NOC admin 1
      - "203.0.113.11"   # NOC admin 2
      - "198.51.100.5"   # SOC analyst jump host

  - name: "MALICIOUS_DOMAINS"
    type: "fqdn"
    description: "Known APT41 C2 domains (from TWCERT advisory)"
    values:
      - "evil-c2.example.com"
      - "apt41-update.chinacloud.cn"
      - "telemetry.microsoft-update.org"  # Typosquatting

  - name: "INTERNAL_DNS"
    type: "hosts"
    description: "Authorized internal DNS servers"
    values:
      - "10.0.0.53"
      - "10.0.0.54"

  - name: "WEB_SERVERS"
    type: "network"
    description: "DMZ web server subnet"
    values:
      - "10.10.10.0/24"

# Firewall Rules (ORDER MATTERS: first match wins)
# Format: [source, destination, protocol, port, action, description, log]
# source/dest: alias name, "any", or CIDR
# protocol: tcp, udp, icmp, any
# port: number, "any", or range "1024-65535"
# action: pass, block, reject
# log: true/false
rules:
  # Management access — SPECIFIC ALLOWS FIRST
  - ["ADMIN_IPS", "any", "tcp", 22, "pass", "Admin SSH from authorized IPs only", true]
  - ["ADMIN_IPS", "any", "tcp", 443, "pass", "Admin HTTPS to management interfaces", true]

  # DNS — only to authorized servers
  - ["any", "INTERNAL_DNS", "udp", 53, "pass", "Internal DNS queries", false]
  - ["any", "INTERNAL_DNS", "tcp", 53, "pass", "Internal DNS zone transfers", true]

  # Web traffic — LAN to DMZ web servers only
  - ["any", "WEB_SERVERS", "tcp", "80,443", "pass", "HTTP/HTTPS to DMZ web servers", false]

  # Block known malicious domains (DNS sinkhole)
  - ["any", "MALICIOUS_DOMAINS", "any", "any", "block", "Block APT41 C2 domains", true]

  # Block outbound to known bad countries (geoip) — placeholder
  - ["any", "CN", "any", "any", "block", "Block China (CN) - APT41 origin", true]
  - ["any", "KP", "any", "any", "block", "Block North Korea (KP)", true]
  - ["any", "IR", "any", "any", "block", "Block Iran (IR)", true]
  - ["any", "RU", "any", "any", "block", "Block Russia (RU)", true]

  # Block SSH brute force (rate limiting handled by firewall state)
  - ["any", "any", "tcp", 22, "block", "Block all other SSH", true]

  # Block Telnet (insecure)
  - ["any", "any", "tcp", 23, "block", "Block Telnet", true]

  # Block SMB/NetBIOS (lateral movement)
  - ["any", "any", "tcp", "139,445", "block", "Block SMB/NetBIOS", true]
  - ["any", "any", "udp", "137,138", "block", "Block NetBIOS", true]

  # Block RDP (remote desktop)
  - ["any", "any", "tcp", 3389, "block", "Block RDP", true]

  # Block common malware ports
  - ["any", "any", "tcp", "4444,5555,6666,7777,8888,9999", "block", "Block common C2 ports", true]

  # Default deny with logging
  - ["any", "any", "any", "any", "block", "Default deny all", true]
```

## The Test Cases (32 Scenarios)

The simulator validates these exact flows. Your rules **must** produce these results.

| Category | Count | Description |
|----------|-------|-------------|
| **Admin SSH (allow)** | 3 | From ADMIN_IPS to management ports |
| **Admin HTTPS (allow)** | 2 | From ADMIN_IPS to mgmt interfaces |
| **Internal DNS (allow)** | 3 | UDP/TCP 53 to INTERNAL_DNS only |
| **Web to DMZ (allow)** | 4 | HTTP/HTTPS from LAN to WEB_SERVERS |
| **Malicious Domain (block)** | 4 | DNS/HTTP to MALICIOUS_DOMAINS |
| **GeoIP Block (block)** | 4 | Traffic to CN/KP/IR/RU |
| **SSH Brute Force (block)** | 3 | SSH from non-admin IPs |
| **Insecure Protocols (block)** | 3 | Telnet, SMB, RDP |
| **Malware Ports (block)** | 3 | Common C2 ports (4444, 5555, etc.) |
| **Default Deny (block)** | 3 | Random unmatched traffic |

## What You Hand In

1. **`firewall_rules.yaml`** — your final rule set (committed).
2. **`firewall_results.csv`** — simulator output showing all 32 tests with actual vs expected (committed).
3. **`RULE_JUSTIFICATION.md`** — 300-500 words covering:
   - Why specific allows come before blocks (rule ordering principle)
   - How aliases improve maintainability vs. hardcoded IPs
   - The geoIP blocking strategy: effectiveness vs. false positives
   - One trade-off you made (e.g., blocking entire countries vs. specific ASNs)

## The Gate (Auto-Grading)

The GitHub Action will verify:

- `firewall_rules.yaml` exists and is valid YAML with `aliases` and `rules` sections.
- `firewall_results.csv` exists and has 32 rows.
- All 32 test cases match expected result (PASS = 100%).
- `RULE_JUSTIFICATION.md` exists and is 300-500 words.
- At least 3 aliases defined and referenced in rules.
- No "pass any any any any" rules before the default deny.

---

## Files

| File | What It Is |
|------|------------|
| `firewall_rules.yaml` | **Your rules.** Edit this. Template provided. |
| `firewall_sim.py` | The simulation engine. Read it. Do not edit it. |
| `THREAT_BRIEF.md` | The threat intel & requirements. Read before writing rules. |
| `firewall_results.csv` | **Your output.** Created when you run the simulator. |
| `RULE_JUSTIFICATION.md` | **Your write-up.** Create this after simulation passes. |