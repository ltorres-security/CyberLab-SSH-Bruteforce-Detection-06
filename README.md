# CyberLab 06 — SSH Brute-Force Attack & Automated Detection

## Objective
Simulate a real SSH password brute-force attack from an attacker VM (Kali Linux) against a victim VM (Ubuntu), capture and analyze the resulting evidence in the systemd journal, and build a custom Bash tool that automatically detects the attack pattern from the logs.

This lab extends CyberLab 04 (SSH Authentication), which analyzed a single successful and a single failed login. Here, the same evidence is examined at scale — multiple rapid failures from one source — which is the real signature of a brute-force attempt.

**MITRE ATT&CK:** T1110 (Brute Force) / T1110.001 (Password Guessing)

**Lab date:** November 25-26, 2026
**VM local time:** America/New_York (EST, UTC-05:00)

## Environment

| Role | VM | OS | IP (host-only) | RAM | vCPUs |
|---|---|---|---|---|---|
| Victim | CyberLab-Ubuntu | Ubuntu 25.04 "Plucky Puffin" (64-bit) | 192.168.56.101 | 6144 MB | 4 |
| Attacker | Kali | Kali Linux 2026.3 (VirtualBox amd64) | 192.168.56.102 | 4096 MB | 2 |

**Network:** Both VMs have two adapters — Adapter 1 in NAT (internet access) and Adapter 2 on a VirtualBox Host-Only Adapter, isolating all attack traffic from the internet and from the host's real network.

**Tools:** VirtualBox, OpenSSH server, UFW, Nmap, Hydra, journalctl, Bash (grep, awk, sort, uniq).

**Test account:** a dedicated low-privilege user, labtest, was created on Ubuntu with an intentionally weak password (123456) so the attack never touches the real user account.

## Part 1 — Building the attack infrastructure

### 1.1 Host-only network
Configured Adapter 2 on both VMs as a Host-Only Adapter on the same virtual network, giving:
- Ubuntu: 192.168.56.101
- Kali: 192.168.56.102

Verified with `ip -br a` on both VMs.

### 1.2 Connectivity test

ping -c 4 192.168.56.101

Result: 4/4 packets received, 0% packet loss — Kali can reach Ubuntu over the isolated network.

### 1.3 Reconnaissance with Nmap

nmap -p 22 192.168.56.101

First result: 22/tcp filtered ssh — the port was not reachable from Kali even though sshd was confirmed listening on 0.0.0.0:22.

![Nmap scan showing port 22 filtered](screenshots/11_kali_nmap_filtered.png)

### 1.4 Finding and fixing the firewall block

sudo ufw status verbose

Showed UFW active, with a default policy of deny on incoming connections — this explained the "filtered" result; UFW was silently dropping the SYN packets from the host-only network.

Fix applied (scoped to the lab network only, not open to the world):

sudo ufw allow from 192.168.56.0/24 to any port 22 proto tcp


![UFW rule allowing SSH from the lab network](screenshots/13_ubuntu_ufw_rule_added.png)

Re-scanning from Kali confirmed the fix:

22/tcp open ssh


![Nmap confirming port 22 is now open](screenshots/14_kali_nmap_open.png)

This was an unplanned but valuable finding: it demonstrates that a real firewall configuration step is required before any SSH-facing service is reachable, even inside a private lab network.

## Part 2 — Executing the attack

### 2.1 Wordlists
On Kali:

echo "labtest" > usuarios.txt
cat <<WORDLIST > contrasenas.txt
admin
password
123456789
qwerty
123456
letmein
welcome
WORDLIST

The correct password (123456) was placed in the middle of the list rather than first, so the attack behaves like a real guessing attempt rather than an immediate hit.

### 2.2 Hydra attack

hydra -L usuarios.txt -P contrasenas.txt ssh://192.168.56.101


Result:

[22][ssh] host: 192.168.56.101 login: labtest password: 123456
1 of 1 target successfully completed, 1 valid password found
Hydra finished at 2026-11-26 00:34:52


![Hydra successfully finding the password](screenshots/15_kali_hydra_attack_result.png)

Hydra ran all 7 candidate passwords as parallel SSH sessions (default 7 tasks) and found the valid credential in about 3 seconds.

## Part 3 — Log analysis (victim side)

sudo journalctl -u ssh --since "2026-11-26 00:34:00" --until "2026-11-26 00:35:30" --no-pager


![Ubuntu journalctl logs showing the attack](screenshots/16_ubuntu_attack_logs_journalctl.png)

### Key findings

- 6 distinct Failed password lines, each with a unique PID and source port, matching the 6 incorrect passwords in the wordlist.
- 1 Accepted password for labtest from 192.168.56.102, matching the correct password (123456). The session opens and closes almost instantly — typical of Hydra's non-interactive validation, not a real interactive login.
- 1 extra connection (Bye Bye [preauth]) with no associated Failed password line — most likely Hydra's initial SSH protocol probe before the real attack, and not counted as a failed credential attempt.
- Automatic defense observed:

srclimit_penalise: 192.168.56.102/32: activating ipv4 penalty of 20 seconds for penalty: failed authentication

  OpenSSH's built-in PerSourcePenalties feature detected the repeated failures from a single source and throttled that IP for 20 seconds — without any additional tool such as fail2ban installed.
- PAM vs. sshd correlation: each failed attempt produced two related log lines — pam_unix(sshd:auth): authentication failure (from the generic Linux authentication layer, PAM) and Failed password ... ssh2 (from sshd's own SSH-protocol layer). These are two log sources describing the same event, not two separate attempts — the same correlation principle learned in CyberLab 04.

## Part 4 — Automated detection script

A Bash script, ssh_bruteforce_check.sh, was built to automate the manual analysis above.

### Design

journalctl -u ssh --since "$SINCE" --until "$UNTIL" --no-pager
| grep "Failed password" # keep only failed-login lines
| awk '{print $11}' # extract the source IP (field 11)
| sort | uniq -c # count occurrences per IP
| while read -r count ip; do # compare each count to the threshold
...
done


### Test 1 — Positive case (attack window) and Test 2 — Negative/control case

sudo ./ssh_bruteforce_check.sh "2026-11-26 00:34:00" "2026-11-26 00:35:30"

[ALERTA] Posible fuerza bruta SSH desde 192.168.56.102 — 6 intentos fallidos

sudo ./ssh_bruteforce_check.sh "2026-11-25 09:48:00" "2026-11-25 09:49:30"

No output — no Failed password events occurred in that window (a single successful login), so no alert was raised. This confirms the script does not produce false positives against normal authentication traffic.

![Detection script raising an alert, and staying silent on the control case](screenshots/20_ubuntu_script_alert_detected.png)

### Test 3 — Default window (no arguments)

sudo ./ssh_bruteforce_check.sh

Defaults to the last 10 minutes, making the tool usable for quick manual checks without calculating timestamps by hand.

![Detection script running with its default time window](screenshots/22_ubuntu_script_default_and_control_tests_b.png)

## Conclusion
The attack produced a clear, repeatable signature in the systemd journal: a burst of Failed password events from a single source IP within seconds, followed by OpenSSH's own rate-limiting response. Manually reviewing journalctl confirmed this pattern, and the ssh_bruteforce_check.sh script automated the same detection logic — correctly flagging the attack window while staying silent during normal login activity.

## Mitigation
- Already observed: OpenSSH's PerSourcePenalties throttled the attacking IP automatically.
- fail2ban: bans an IP for a configurable period after N failures — a stronger, persistent version of the built-in penalty.
- Disable password authentication: PasswordAuthentication no in sshd_config, enforcing SSH key-based login only.
- Disable root login: PermitRootLogin no.
- Network-level control: the UFW rule applied here (allow from 192.168.56.0/24) is the lab equivalent of restricting SSH to a known management network/VPN in production.
- Monitoring: forward these logs to a SIEM to alert in real time instead of running the script manually.

## Limitations / next steps
- The detection threshold (5 failures) is static; a slow, low-and-slow attack from many different IPs would evade it.
- Detection is per-IP only; it does not yet correlate multiple usernames targeted by the same source.
- Next step: feed these logs into a SIEM (e.g., Wazuh) and recreate this same detection rule there.
