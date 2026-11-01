#!/usr/bin/env python3
"""
Firewall Simulator
AP Cybersecurity Unit 3, Lesson 15

DO NOT EDIT THIS SCRIPT. Run it as-is.
The simulation logic is the assignment; your firewall_rules.yaml design is the grade.
"""

import yaml
import ipaddress
import sys
import csv
import re
from datetime import datetime

# ---- CONFIG ----
RULES_FILE = "firewall_rules.yaml"
OUTPUT_CSV = "firewall_results.csv"

# GeoIP mapping for test IPs (simplified for simulator)
GEOIP_MAP = {
    "42.1.2.3": "CN",
    "175.4.5.6": "CN",
    "203.7.8.9": "KP",
    "203.10.11.12": "IR",
    "203.13.14.15": "RU",
    # Malicious domains resolve to these IPs for testing
    "evil-c2.example.com": "42.1.2.3",
    "apt41-update.chinacloud.cn": "175.4.5.6",
    "telemetry.microsoft-update.org": "203.7.8.9",
}


def load_rules():
    """Load and validate firewall_rules.yaml."""
    try:
        with open(RULES_FILE, 'r') as f:
            data = yaml.safe_load(f)
        print(f"[+] Loaded rules from {RULES_FILE}")
        return data
    except FileNotFoundError:
        print(f"[!] Error: {RULES_FILE} not found.")
        sys.exit(1)
    except yaml.YAMLError as e:
        print(f"[!] Error parsing YAML: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error loading rules: {e}")
        sys.exit(1)


def resolve_alias(value, aliases):
    """Resolve an alias to its values. Returns list of strings (IPs, networks, domains)."""
    if value == "any":
        return ["any"]

    # Check if it's an alias name
    for alias in aliases:
        if alias["name"] == value:
            return alias["values"]

    # Not an alias — treat as literal (CIDR, IP, or domain)
    return [value]


def ip_matches(ip_str, pattern):
    """Check if an IP matches a pattern (CIDR, exact IP, or 'any')."""
    if pattern == "any":
        return True

    try:
        ip = ipaddress.ip_address(ip_str)
        # Check if pattern is a network
        net = ipaddress.ip_network(pattern, strict=False)
        return ip in net
    except ValueError:
        # Pattern might be a domain or something else
        return ip_str == pattern


def domain_matches(domain, pattern):
    """Check if a domain matches a pattern (exact or suffix)."""
    if pattern == "any":
        return True
    # Exact match or subdomain match
    return domain == pattern or domain.endswith("." + pattern)


def geoip_matches(ip_str, country_code):
    """Check if an IP matches a country code (via GEOIP_MAP)."""
    return GEOIP_MAP.get(ip_str) == country_code


def port_match(rule_port, flow_port):
    """Check if a rule's port matches the flow's port."""
    if rule_port == "any":
        return True
    if isinstance(rule_port, int):
        return rule_port == flow_port
    if isinstance(rule_port, str):
        # Handle comma-separated: "80,443" or ranges: "1024-65535"
        parts = rule_port.split(",")
        for part in parts:
            part = part.strip()
            if "-" in part:
                start, end = map(int, part.split("-"))
                if start <= flow_port <= end:
                    return True
            else:
                try:
                    if int(part) == flow_port:
                        return True
                except ValueError:
                    pass
    return False


def proto_match(rule_proto, flow_proto):
    """Check if a rule's protocol matches the flow's protocol."""
    return rule_proto == "any" or rule_proto == flow_proto


def evaluate_rule(flow, rule, aliases):
    """
    Evaluate a single firewall rule against a flow.
    Returns: (matched: bool, action: str, description: str, log: bool)
    """
    r_src, r_dst, r_proto, r_port, r_action, r_desc, r_log = rule

    src_ip = flow["src"]
    dst_raw = flow["dst"]
    proto = flow["proto"]
    port = flow["port"]

    # Resolve source
    src_patterns = resolve_alias(r_src, aliases)
    src_match = any(ip_matches(src_ip, p) for p in src_patterns)

    # Resolve destination
    dst_patterns = resolve_alias(r_dst, aliases)
    dst_match = False
    for p in dst_patterns:
        # Check IP/CIDR match
        if ip_matches(dst_raw, p):
            dst_match = True
            break
        # Check domain match
        if domain_matches(dst_raw, p):
            dst_match = True
            break
        # Check geoip match
        if p in ["CN", "KP", "IR", "RU"] and geoip_matches(dst_raw, p):
            dst_match = True
            break
        # Check if malicious domain resolves to this IP
        if p in GEOIP_MAP and GEOIP_MAP[p] == dst_raw:
            dst_match = True
            break

    if src_match and dst_match and proto_match(r_proto, proto) and port_match(r_port, port):
        return True, r_action, r_desc, r_log

    return False, None, None, None


def simulate_flow(flow, rules_data):
    """Simulate a single traffic flow through the firewall."""
    aliases = rules_data.get("aliases", [])
    rules = rules_data.get("rules", [])

    for rule in rules:
        matched, action, desc, log = evaluate_rule(flow, rule, aliases)
        if matched:
            return action, desc, log

    # No rule matched — implicit deny
    return "block", "No matching rule (implicit deny)", False


def run_simulation(rules_data):
    """Run all test cases and return results."""
    test_cases = rules_data.get("test_cases", [])

    if not test_cases:
        print("[!] No test_cases defined in firewall_rules.yaml")
        return []

    print(f"[+] Running {len(test_cases)} test cases...")
    results = []

    for tc in test_cases:
        flow = {
            "src": tc["src"],
            "dst": tc["dst"],
            "proto": tc["proto"],
            "port": tc["port"]
        }
        actual, matched_desc, logged = simulate_flow(flow, rules_data)
        expected = tc["expected"]
        match = "PASS" if actual == expected else "FAIL"

        results.append({
            "test_id": tc["id"],
            "src_ip": tc["src"],
            "dst_ip": tc["dst"],
            "protocol": tc["proto"],
            "port": tc["port"],
            "expected": expected,
            "actual": actual,
            "result": match,
            "matched_rule": matched_desc,
            "logged": logged,
            "description": tc["desc"]
        })

        status = "✓" if match == "PASS" else "✗"
        print(f"  {status} {tc['id']}: {tc['src']} → {tc['dst']} {tc['proto']}/{tc['port']} = {actual} (expected {expected})")

    return results


def write_results(results):
    """Write results to CSV."""
    fieldnames = [
        "test_id", "src_ip", "dst_ip", "protocol", "port",
        "expected", "actual", "result", "matched_rule", "logged", "description"
    ]

    with open(OUTPUT_CSV, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    print(f"[+] Results written to {OUTPUT_CSV}")


def print_summary(results):
    """Print pass/fail summary."""
    total = len(results)
    passed = sum(1 for r in results if r["result"] == "PASS")
    failed = total - passed

    print("\n" + "=" * 60)
    print("FIREWALL SIMULATION SUMMARY")
    print("=" * 60)
    print(f"Total test cases: {total}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")

    if failed > 0:
        print("\nFAILED TESTS:")
        for r in results:
            if r["result"] == "FAIL":
                print(f"  {r['test_id']}: {r['src_ip']} → {r['dst_ip']} {r['protocol']}/{r['port']}")
                print(f"    Expected: {r['expected']}, Got: {r['actual']}")
                print(f"    Rule: {r['matched_rule']}")
                print(f"    Desc: {r['description']}")
    else:
        print("\n🎉 ALL TESTS PASSED! Your firewall rules are correct.")

    print("=" * 60)


def main():
    print("=" * 60)
    print("FIREWALL SIMULATOR — CHT Perimeter Firewall")
    print(f"Run time: {datetime.now().isoformat()}")
    print("=" * 60)

    rules_data = load_rules()
    results = run_simulation(rules_data)
    write_results(results)
    print_summary(results)

    # Exit code for CI
    failed = sum(1 for r in results if r["result"] == "FAIL")
    sys.exit(1 if failed > 0 else 0)


if __name__ == "__main__":
    main()