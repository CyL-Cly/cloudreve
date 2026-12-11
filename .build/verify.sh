#!/bin/bash
echo "--- WARN/ERROR in recent log ---"
journalctl -u cloudreve -n 60 --no-pager | grep -iE 'warn|error|mismatch' || echo '(none)'
echo "--- HTTP ---"
printf 'root=%s\n' "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5212/)"
curl -s http://127.0.0.1:5212/ | grep -o '<title>[^<]*</title>' || true
printf 'site/config=%s\n' "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5212/api/v4/site/configuration)"
printf 'version.json=%s\n' "$(curl -s http://127.0.0.1:5212/version.json)"
printf 'main js=%s\n' "$(curl -s http://127.0.0.1:5212/ | grep -oE 'assets/index-[A-Za-z0-9_-]+\.js' | head -1)"
echo "--- SERVICE ---"
systemctl is-active cloudreve
systemctl show cloudreve -p NRestarts --value
echo "--- BINARY ---"
ls -la /opt/cloudreve/cloudreve
/opt/cloudreve/cloudreve --version 2>/dev/null || true
