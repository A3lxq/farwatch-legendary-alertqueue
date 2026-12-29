#!/usr/bin/env bash
# verify.sh — proves all 10 flags are reachable, run from the host but
# exercising the guest's own loopback (via SSH) for every step.
#
# This box's mechanic is "classify a group of 5 alerts per the stated
# playbook" -- verify.sh fetches each group, applies the exact
# playbook rules itself (same as a real analyst would from the
# in-app /playbook text), and submits the classification.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2246
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

check() {
    local n="$1" got="$2"
    local want
    want=$(python3 -c "
import hmac, hashlib
d = hmac.new('$RELEASE_SECRET'.encode(), f'farwatch-legendary-alertqueue:$n'.encode(), hashlib.sha256).hexdigest()
print(f'${FLAG_PREFIX}{{{d[:10]}}}')")
    if [ "$got" = "$want" ]; then
        echo "flag $n: OK ($got)"
    else
        echo "flag $n: MISMATCH got='$got' want='$want'" >&2
        exit 1
    fi
}

for n in $(seq 1 10); do
  ALERTS_JSON=$(SSH "curl -s http://localhost:5000/group/$n")
  FORM=$(python3 -c "
import json
data = json.loads('''$ALERTS_JSON''')['alerts']
def verdict(a):
    cat = a['category']
    if cat == 'sqli': return a['status'] == 200
    if cat == 'scanner_ua': return not a['ip'].startswith('192.0.2.')
    if cat == 'portscan': return a['distinct_ports'] >= 20
    if cat == 'afterhours_admin': return a['user'] == 'admin'
    if cat == 'lateral': return a['dport'] in (445, 3389)
    raise ValueError(cat)
parts = [f'alert{i}=' + ('TP' if verdict(a) else 'FP') for i, a in enumerate(data)]
print('&'.join(parts))
")
  FLAG=$(SSH "curl -s -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data '$FORM' http://localhost:5000/classify/$n" \
    | python3 -c "import json,sys; print(json.load(sys.stdin).get('flag','MISSING'))")
  check "$n" "$FLAG"
done

echo
echo "All 10 flags verified end-to-end."
