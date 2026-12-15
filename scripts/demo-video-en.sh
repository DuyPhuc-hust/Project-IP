#!/usr/bin/env bash
# Short, easy-to-read demo for recording (ENGLISH): 3 key scenes, lots of on-screen narration.
#   AUTO=1 PAUSE=9 ./scripts/demo-video-en.sh   (auto-run, 9s pause per step)
#   ./scripts/demo-video-en.sh                   (Enter to advance)
set -uo pipefail
cd "$(dirname "$0")/.."
export EN=1                     # make lab/attack scripts print English
LAB=./scripts/lab.sh
AUTO=${AUTO:-0}
C='\033[1;36m'; Y='\033[1;33m'; G='\033[1;32m'; R='\033[1;31m'; N='\033[0m'
scene() { clear; printf "${C}══════════════════════════════════════════════════════════════════════${N}\n${C}  %s${N}\n${C}══════════════════════════════════════════════════════════════════════${N}\n\n" "$1"; }
say()   { printf "${Y}  » %s${N}\n" "$*"; }
good()  { printf "${G}  ✓ %s${N}\n" "$*"; }
bad()   { printf "${R}  ✗ %s${N}\n" "$*"; }
run()   { printf "${G}\$ %s${N}\n" "$*"; "$@"; echo; }
pause() { if [ "$AUTO" = 1 ]; then sleep "${PAUSE:-9}"; else printf "${Y}[Enter]${N}"; read -r _; fi; }
brk()   { if [ "$AUTO" = 1 ]; then sleep "${1:-3}"; fi; }
quiet() { "$@" >/dev/null 2>&1; }
T0=$(date +%s)

# ---------------------------------------------------------------- Intro
scene "CROWDSEC - BLOCKING BRUTE FORCE & WEB ATTACKS"
say "Lab: web1, web2 protected by CrowdSec; web3 is the Fail2ban control host."
say "Everything runs on an isolated network 10.88.0.0/24."
echo
quiet $LAB reset
run docker compose ps --format 'table {{.Service}}\t{{.Status}}'
pause

# ---------------------------------------------------------------- Scene 1
scene "SCENE 1 - SSH BRUTE FORCE: WITHOUT protection  vs  WITH CROWDSEC"
say "Part A: turn OFF blocking (simulation) to see what happens with no defence."
quiet $LAB simulation on
echo
say "The attacker keeps trying passwords for account admin on web1..."
ATK=attacker2 run $LAB attack ssh web1 45
bad "The attacker FINDS the correct password -> no defence means the account is lost."
pause

say "Part B: turn CrowdSec ON. Same exact attack."
quiet $LAB simulation off; quiet $LAB reset
echo
ATK=attacker run $LAB attack ssh web1 15
good "Line 'Successful logins (Accepted): 0' -> the attacker does NOT get in."
good "Only a few failures, then blocked; later attempts all time out."
echo
say "Look at web1's firewall: the attacker IP is now in the block set."
run docker compose exec -T web1 nft list set ip crowdsec crowdsec-blacklists-crowdsec
good "Every packet from this IP is now DROPped at the kernel level."
pause

# ---------------------------------------------------------------- Scene 2
scene "SCENE 2 - DECISION SHARING (what Fail2ban can NOT do)"
say "Note: so far the attacker ONLY hit web1."
say "Check whether web2 (never touched) blocks that same IP:"
echo
run $LAB check attacker
good "web1 AND web2 both block it - even though web2 was never attacked."
say "Because both share one central decision store (LAPI):"
say "one machine detects -> every machine blocks."
pause

# ---------------------------------------------------------------- Scene 3
scene "SCENE 3 - WAF BLOCKS MALICIOUS PAYLOADS AT THE FIRST REQUEST"
quiet $LAB reset
say "Fire 8 malicious payloads (SQLi, XSS, LFI, RCE, Log4Shell...) at web1 (has WAF)."
say "Unlike brute force: a SINGLE bad request is enough, so it must block immediately."
echo
run $LAB attack web web1
good "web1: all 8/8 get 403 - blocked NOW, the request never reaches the app."
echo
say "Same 8 payloads against web3 (only Fail2ban, no WAF):"
run $LAB attack web web3
bad "web3: payloads ALL GET THROUGH (200) - Fail2ban only reads logs afterwards."
say "Result: 8/8  vs  0/8."
pause

# ---------------------------------------------------------------- Close
scene "SUMMARY"
good "1. Detect & block brute force within seconds (attacker never gets in)."
good "2. Share the block decision to every server (web1 detects, web2 blocks too)."
good "3. Block web payloads at the first request: 8/8 vs Fail2ban 0/8."
echo
say "Detailed comparison figures vs Fail2ban: see the report and slides."
quiet $LAB reset
printf "\n${G}End of demo (%ds).${N}\n" $(( $(date +%s) - T0 ))
brk 4
