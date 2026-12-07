# ulogd2: nhận gói tin bị log từ nftables (log group 1) và gửi ra syslog (local2)
[global]
logfile="/var/log/ulogd.log"
loglevel=3
plugin="__PLUGDIR__/ulogd_inppkt_NFLOG.so"
plugin="__PLUGDIR__/ulogd_raw2packet_BASE.so"
plugin="__PLUGDIR__/ulogd_filter_IFINDEX.so"
plugin="__PLUGDIR__/ulogd_filter_IP2STR.so"
plugin="__PLUGDIR__/ulogd_filter_PRINTPKT.so"
plugin="__PLUGDIR__/ulogd_output_SYSLOG.so"
stack=log1:NFLOG,base1:BASE,ifi1:IFINDEX,ip2str1:IP2STR,print1:PRINTPKT,sys1:SYSLOG

[log1]
group=1

[sys1]
facility=LOG_LOCAL2
level=LOG_NOTICE
