# U3 L15: Firewall Configuration Lab

**Unit 3 — Securing Networks | Period 10 (Mon Dec 7) | TECH DAY**

You are the security engineer for a small company. Edit `firewall_rules.yaml`, then run the
simulator and make all 32 connection tests pass. The shipped file contains **no rules** —
writing them is your job. An implicit DENY ALL applies when no rule matches.

## Workspace

1. Open `https://vscode.ivycollegiate.org/<your-username>/`.
2. In the terminal, clone the template into your home folder:
   `git clone https://github.com/ivycollegiate-development/apcyber-u3-firewall-config-lab.git`
3. `cd apcyber-u3-firewall-config-lab`
4. Read `THREAT_BRIEF.md` and the aliases at the top of `firewall_rules.yaml`.
5. Do NOT use Codespaces, GitHub Classroom, or a `/workspaces/...` path — this course runs on the VPS only.

## Runtime

Python 3.10+ with `pyyaml` is already installed on the VPS. Check with
`python3 --version` and `python3 -c "import yaml; print(yaml.__version__)"`.
Run the simulator with:

```bash
python3 firewall_sim.py
```

It prints one line per test and a final `Passed: N/32` score. Use that output to revise
your rules. Rules are evaluated top-down by priority; the first match wins.

## Deliverables (submit both via Google Classroom)

1. A commit on `main` containing your final `firewall_rules.yaml` and `firewall_sim_output.txt`
   (generate with `python3 firewall_sim.py | tee firewall_sim_output.txt`).
2. `RULE_JUSTIFICATION.md`, **300–500 words**, explaining: why the threat-host rules come
   before the general allow rules; how you prevented inbound admin SSH from becoming a
   general internet-facing service; and how default-deny protects the DMZ and internal LAN.

An optional GitHub Actions workflow checks the 32 tests and the 300–500 word justification.
It is advisory only — treat `python3 firewall_sim.py` output as authoritative. Do not open
pull requests.

## Academic integrity

The rule set in this repository is intentionally blank. Do not copy rules from another
student, from a previous semester, or from any answer key. The teacher key is not shared.
