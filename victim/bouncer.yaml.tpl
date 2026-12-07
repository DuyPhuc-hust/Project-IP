# CrowdSec firewall bouncer - chế độ nftables.
# Bouncer định kỳ hỏi LAPI danh sách decision rồi nạp IP bị cấm vào nftables set.
mode: nftables
update_frequency: 2s
log_mode: file
log_dir: /var/log/
log_level: info
api_url: __LAPI_URL__
api_key: __BOUNCER_KEY__
insecure_skip_verify: false
disable_ipv6: true
deny_action: DROP
deny_log: false
supported_decisions_types:
  - ban
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
nftables:
  ipv4:
    enabled: true
    set-only: false
    table: crowdsec
    chain: crowdsec-chain
    priority: -10
  ipv6:
    enabled: false
    set-only: false
    table: crowdsec6
    chain: crowdsec6-chain
    priority: -10
nftables_hooks:
  - input
prometheus:
  enabled: true
  listen_addr: 0.0.0.0
  listen_port: 60601
