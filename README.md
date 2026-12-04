# U3 L15: Firewall Configuration Lab

**Unit 3 — Securing Networks | Period 10 (Mon Dec 7) | TECH DAY**

You are the security engineer for a small company. Edit `firewall_rules.yaml`, then run the
simulator and make all 32 connection tests pass. The shipped file contains **no rules** —
writing them is your job. An implicit DENY ALL applies when no rule matches.

## Workspace

1. Open `https://vscode.ivycollegiate.org/<your-username>/`.
2. In the terminal, clone the template into your home folder — this becomes your own
   writable working copy:
   `git clone https://github.com/ivycollegiate-development/apcyber-u3-firewall-config-lab.git`
3. `cd apcyber-u3-firewall-config-lab`
4. Read `THREAT_BRIEF.md` and the aliases at the top of `firewall_rules.yaml`.
5. Do NOT use Codespaces, GitHub Classroom, or a `/workspaces/...` path — this course runs on the VPS only.
6. Read "Deliverables" below before you start: you hand in files, not a commit.

## Runtime

Python 3.10+ with `pyyaml` is already installed on the VPS. Check with
`python3 --version` and `python3 -c "import yaml; print(yaml.__version__)"`.
Run the simulator with:

```bash
python3 firewall_sim.py
```

It prints one line per test and a final `Passed: N/32` score. Use that output to revise
your rules. Rules are evaluated top-down by priority; the first match wins.

## Deliverables (attach all three files in Google Classroom)

1. `firewall_rules.yaml` — your final rule set.
2. `firewall_sim_output.txt` — the full simulator run showing your final score
   (generate with `python3 firewall_sim.py | tee firewall_sim_output.txt`).
3. `RULE_JUSTIFICATION.md`, **300–500 words**, explaining: why the threat-host rules come
   before the general allow rules; how you prevented inbound admin SSH from becoming a
   general internet-facing service; and how default-deny protects the DMZ and internal LAN.

**Do not commit and do not push.** Your clone is a local copy with no write access to the
GitHub repo, so `git push` fails with a permission error — that is expected, not a mistake
to fix. A commit on your VPS is never seen by me and is not graded. The three attached
files are the submission.

If a command fails, paste the exact error text into a private comment on the assignment.
A screenshot is not a substitute for the files.

The simulator's own `Passed: N/32` line is the authoritative score. No autograder runs on
your copy. Do not open pull requests.

## Academic integrity

The rule set in this repository is intentionally blank. Do not copy rules from another
student, from a previous semester, or from any answer key. The teacher key is not shared.
