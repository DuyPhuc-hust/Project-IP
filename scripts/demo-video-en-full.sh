#!/usr/bin/env bash
# FULL demo for recording (ENGLISH), 11 scenes - the English twin of demo-video.sh.
# No blackhole wait between scenes: each scene uses a different attacker / scenario.
#   ./scripts/demo-video-en-full.sh          Enter to advance (narrator controls pace)
#   AUTO=1 ./scripts/demo-video-en-full.sh    auto-run (PAUSE=8 to dwell longer per scene)
set -uo pipefail
cd "$(dirname "$0")/.."
export EN=1                     # make lab/attack scripts print English
LAB=./scripts/lab.sh
AUTO=${AUTO:-0}
C='\033[1;36m'; Y='\033[1;33m'; G='\033[1;32m'; N='\033[0m'
scene() { clear; printf "${C}══════════════════════════════════════════════════════════════════════${N}\n${C}  %s${N}\n${C}══════════════════════════════════════════════════════════════════════${N}\n" "$1"; [ -n "${2:-}" ] && printf "${Y}  %s${N}\n\n" "$2"; }
run()   { printf "${G}\$ %s${N}\n" "$*"; "$@"; echo; }
say()   { printf "${Y}  %s${N}\n" "$*"; }
pause() { if [ "$AUTO" = 1 ]; then sleep "${PAUSE:-${1:-3}}"; else printf "${Y}[Enter]${N}"; read -r _; fi; }
quiet() { "$@" >/dev/null 2>&1; }
T0=$(date +%s)

scene "CROWDSEC LAB - blocking scanning, brute force, rate limiting, blocklist sharing" \
      "web1, web2: CrowdSec (web2 adds faillock) - web3: Fail2ban control - isolated lab network"
quiet $LAB reset
run docker compose ps --format 'table {{.Service}}\t{{.Status}}'
run docker compose exec -T crowdsec cscli bouncers list
pause

scene "1. SSH brute force WITHOUT blocking (simulation mode) - from attacker2" "CrowdSec only detects -> the attacker keeps trying until the password is right"
quiet $LAB simulation on
ATK=attacker2 run $LAB attack ssh web1 45
run docker compose exec -T crowdsec cscli alerts list -l 3
quiet $LAB simulation off; quiet $LAB reset
pause

scene "2. SSH brute force WITH CrowdSec - from attacker" "A few failures -> IP goes into the nftables set, every packet DROPped; web2 blocks it too (shared via LAPI)"
run $LAB attack ssh web1 15
run docker compose exec -T web1 nft list set ip crowdsec crowdsec-blacklists-crowdsec
run $LAB check attacker
pause

scene "3. Web attack: inline WAF (CrowdSec AppSec)" "Every request is checked BEFORE it reaches the application"
quiet $LAB reset
run $LAB attack web web1
say "web3 (Fail2ban, no WAF):"
run $LAB attack web web3
pause

scene "4. Rate limiting - from user" "Custom scenario lab/http-flood: burst up to 100 requests, sustain 10 req/s; above that -> 2-minute ban"
ATK=user run $LAB attack flood web1 8
run docker compose exec -T crowdsec cscli decisions list -i 10.88.0.44
say "Concurrent-connection limit per IP (nginx limit_conn 30):"
run $LAB connlimit
pause

scene "5. TCP SYN port scan - from attacker" "No application logs -> the firewall logs dropped SYN packets, CrowdSec reads them and blocks the IP"
sleep 10; quiet $LAB reset   # let scene 3's AppSec alerts flush to the LAPI before clearing decisions
LIMIT=15 run $LAB attack portscan web1
run docker compose exec -T crowdsec cscli alerts list -s crowdsecurity/iptables-scan-multi_ports -l 2
pause

scene "6. HTTP scanning (probing sensitive files) - from attacker2" "Probing requests get 403 from AppSec, the IP is blocked"
quiet $LAB reset
ATK=attacker2 run $LAB attack scan web2
run docker compose exec -T crowdsec cscli decisions list -i 10.88.0.77
pause

scene "7. Web login brute force (/admin/) - from attacker" "nginx limit_req slows it down (429) + custom scenario lab/http-auth-bf blocks the IP"
quiet $LAB reset
run $LAB attack webbf web1 12
pause

scene "8. Shared blocklist and whitelist" "attacker2 is on the blocklist -> blocked before it attacks; admin is whitelisted -> never blocked"
quiet $LAB reset
run $LAB blocklist
run $LAB check attacker2 admin
pause

scene "9. Comparison: Fail2ban on web3" "Fail2ban blocks brute force, but only on that one host"
quiet $LAB reset
run docker compose exec -T -e EN=1 attacker /opt/attack/ssh-bruteforce.sh web3 admin 12
run $LAB f2b
run $LAB check attacker
say "Measured comparison (10 runs, same host image, same wordlist, 4 threads):"
say "  SSH failed logins getting through : CrowdSec 7.2 +/- 1.6    Fail2ban 11.6 +/- 1.2"
say "  Time until blocked                : CrowdSec 9.0 +/- 1.3 s  Fail2ban 7.9 +/- 1.4 s"
say "  Password found                    : 0/10 for both -> neither attacker gets in"
say "  Share the block to other servers  : CrowdSec YES (web2)     Fail2ban NO"
say "  8 web payloads blocked            : CrowdSec 8/8 (AppSec)   Fail2ban 0/8"
pause

scene "10. TCVN 11930 on web2: account lockout + restricted admin address" "pam_faillock counts per ACCOUNT, complementing CrowdSec's per-IP counting"
quiet $LAB reset
run $LAB harden
pause

scene "11. Monitoring and exporting alerts to a SIEM" "Grafana: http://127.0.0.1:3000 - each alert is one JSON line for Wazuh to read"
run $LAB notify 6
docker compose exec -T crowdsec cscli capi status 2>&1 | grep -v -i 'username\|credentials'
quiet $LAB reset
printf "\n${G}End of demo (%ds).${N}\n" $(( $(date +%s) - T0 ))
