# Tích hợp với hệ thống khác

Đề bài khuyến khích tích hợp với phần mềm của nhóm khác (gửi log/metric về Wazuh, Grafana; SSO qua Keycloak). Lab đã chuẩn bị sẵn các điểm tích hợp dưới đây.

## 1. Grafana / Prometheus (đã chạy trong lab)

- CrowdSec xuất metric ở `10.88.0.10:6060/metrics`, firewall bouncer xuất ở `:60601/metrics`.
- Dashboard "CrowdSec Lab" đã được provision sẵn (http://127.0.0.1:3000).
- Muốn đẩy sang Grafana/Prometheus của nhóm khác: thêm vào `prometheus.yml` của họ:
  ```yaml
  - job_name: crowdsec
    static_configs: [{ targets: ["<IP máy chạy lab>:6060"] }]
  ```
  (khi đó cần publish cổng 6060 của container crowdsec ra ngoài)

## 2. Wazuh (SIEM)

CrowdSec ghi mỗi alert thành một dòng JSON vào `/var/log/crowdsec-alerts/alerts.json` (plugin `file_default`, cấu hình ở `crowdsec/notifications/file.yaml`; được bật trong mọi profile). Xem nhanh bằng lệnh `./scripts/lab.sh notify`.

Ví dụ một dòng:
```json
{ "time": "2026-12-07T10:13:37Z", "program": "crowdsec", "alert": { "scenario": "crowdsecurity/ssh-bf", "source": { "ip": "10.88.0.66", ... }, "decisions": [ { "type": "ban", "duration": "15m", ... } ], ... } }
```

**Phía Wazuh agent** (cài trên máy chạy lab, mount volume `crowdsec-lab_cs-alerts`), thêm vào `ossec.conf`:
```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/crowdsec-alerts/alerts.json</location>
</localfile>
```

**Phía Wazuh manager**, thêm rule vào `/var/ossec/etc/rules/local_rules.xml`:
```xml
<group name="crowdsec,">
  <rule id="100500" level="10">
    <decoded_as>json</decoded_as>
    <field name="program">crowdsec</field>
    <description>CrowdSec: $(alert.scenario) từ $(alert.source.ip)</description>
  </rule>
  <rule id="100501" level="12">
    <if_sid>100500</if_sid>
    <field name="alert.scenario">appsec|CVE</field>
    <description>CrowdSec AppSec/CVE: $(alert.scenario) từ $(alert.source.ip)</description>
  </rule>
</group>
```
> Phần Wazuh chưa được kiểm thử trong lab vì cần hệ thống Wazuh của nhóm khác. Khi tích hợp, dùng `wazuh-logtest` để kiểm tra rule.

Cách khác: nhóm Wazuh có thể dùng Active Response gọi `cscli decisions add` để CrowdSec chặn theo phát hiện của Wazuh (tích hợp hai chiều).

## 3. Telegram (gửi thông báo khi có IP bị chặn)

1. Tạo bot qua @BotFather để lấy `TOKEN`; nhắn cho bot một tin rồi mở `https://api.telegram.org/bot<TOKEN>/getUpdates` để lấy `chat_id`.
2. Tạo file `crowdsec/notifications/telegram.yaml`:
   ```yaml
   type: http
   name: telegram
   log_level: info
   format: |
     {
       "chat_id": "<CHAT_ID>",
       "text": "{{range . -}}CrowdSec: {{.Scenario}} | IP {{.Source.Value}} | {{range .Decisions}}{{.Type}} {{.Duration}}{{end}}\n{{end}}"
     }
   url: https://api.telegram.org/bot<TOKEN>/sendMessage
   method: POST
   headers:
     Content-Type: application/json
   ```
3. Mount file vào container (`docker-compose.yml`, service `crowdsec`):
   `- ./crowdsec/notifications/telegram.yaml:/etc/crowdsec/notifications/telegram.yaml:ro`
4. Thêm `- telegram` vào mục `notifications:` của profile mong muốn trong `crowdsec/profiles.yaml`, rồi chạy `docker compose up -d crowdsec`.
5. Kiểm tra: `docker compose exec crowdsec cscli notifications test telegram`.

> **Không commit TOKEN lên Git** (repo đang public). Hãy đưa file vào `.gitignore` hoặc dùng biến môi trường.

## 4. Keycloak (SSO cho Grafana)

Grafana hỗ trợ OAuth generic. Thêm biến môi trường cho service `grafana`:
```yaml
GF_AUTH_GENERIC_OAUTH_ENABLED: "true"
GF_AUTH_GENERIC_OAUTH_NAME: Keycloak
GF_AUTH_GENERIC_OAUTH_CLIENT_ID: grafana
GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET: <secret>
GF_AUTH_GENERIC_OAUTH_SCOPES: openid profile email
GF_AUTH_GENERIC_OAUTH_AUTH_URL: https://<keycloak>/realms/<realm>/protocol/openid-connect/auth
GF_AUTH_GENERIC_OAUTH_TOKEN_URL: https://<keycloak>/realms/<realm>/protocol/openid-connect/token
GF_AUTH_GENERIC_OAUTH_API_URL: https://<keycloak>/realms/<realm>/protocol/openid-connect/userinfo
```
(cần nhóm Keycloak tạo client `grafana` với redirect URI `http://127.0.0.1:3000/login/generic_oauth`)
