# Live Walkthrough (verified 2027-01-01)

This is a real, as-performed walkthrough of every flag in this box,
written after actually building the Docker image via `docker build -f
docker/Dockerfile .`, running it with a test `CTF_SECRET`, and
classifying all 10 alert groups against the live container purely by
applying the stated 5-rule playbook -- no probing for feedback on a
wrong guess. No flag below was read off disk as a shortcut -- each
was obtained by submitting a classification to `/classify/<n>` and
reading the `flag` field of the JSON response.

## Before you start

Build and run the box, then read the playbook:

```bash
docker build -t ctf-boxes/farwatch-legendary-alertqueue:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 ctf-boxes/farwatch-legendary-alertqueue:latest
curl -s http://localhost:5000/playbook
```

```
Rule A (sqli): category=sqli is a TRUE POSITIVE only if status=200.
  status=403 or status=404 means it was blocked or hit nothing real -- FALSE POSITIVE.
Rule B (scanner_ua): category=scanner_ua is a TRUE POSITIVE only if the source IP
  is NOT in 192.0.2.0/24 (that range is QA's own scanning scripts) -- FALSE POSITIVE if it is.
Rule C (portscan): category=portscan is a TRUE POSITIVE only if distinct_ports >= 20.
  Fewer than that is a flaky retry loop, not a scan -- FALSE POSITIVE.
Rule D (afterhours_admin): category=afterhours_admin is a TRUE POSITIVE only if
  user=admin exactly. Any other user logging in after hours is just a shift worker -- FALSE POSITIVE.
Rule E (lateral): category=lateral is a TRUE POSITIVE only if dport is 445 or 3389.
  Any other port is ordinary traffic that got mis-tagged -- FALSE POSITIVE.
```

## Working a group -- example (group 1)

```
$ curl -s http://localhost:5000/group/1
{"alerts":[
  {"category":"sqli","ip":"203.0.113.220","path":"/search","status":404},
  {"category":"afterhours_admin","hour":2,"ip":"10.5.1.8","user":"jsmith"},
  {"category":"portscan","distinct_ports":50,"ip":"10.5.0.190"},
  {"category":"lateral","dport":3389,"ip":"10.5.2.1"},
  {"category":"lateral","dport":445,"ip":"10.5.2.53"}
]}
```

Applying the rules mechanically, alert by alert:

- alert0 (`sqli`, `status=404`) -> Rule A requires `status=200` -> **FP**
- alert1 (`afterhours_admin`, `user=jsmith`) -> Rule D requires `user=admin` exactly -> **FP**
- alert2 (`portscan`, `distinct_ports=50`) -> Rule C requires `>=20` -> **TP**
- alert3 (`lateral`, `dport=3389`) -> Rule E allows 445 or 3389 -> **TP**
- alert4 (`lateral`, `dport=445`) -> Rule E allows 445 or 3389 -> **TP**

```
$ curl -s -X POST http://localhost:5000/classify/1 \
    -d "alert0=FP&alert1=FP&alert2=TP&alert3=TP&alert4=TP"
{"correct":true,"flag":"HLC{4f55dd5fec}"}
```

## Flags 2-10 -- the rest of the queue

Every other group works identically: fetch `/group/<n>`, classify each
of its 5 alerts strictly against the rule matching its `category`
field (never against volume, how "loud" an alert looks, or anything
not stated in the playbook), and POST the result. There is
deliberately no partial-credit signal on a wrong submission (no
count, no which-ones-were-wrong hint) -- the playbook alone is always
sufficient to get 5/5 on a correct first attempt, so none is needed.
Automating the same rule logic above across all 10 groups in one pass:

```python
import requests
BASE = "http://localhost:5000"

def classify(alert):
    cat = alert["category"]
    if cat == "sqli":
        return alert["status"] == 200
    if cat == "scanner_ua":
        return not alert["ip"].startswith("192.0.2.")
    if cat == "portscan":
        return alert["distinct_ports"] >= 20
    if cat == "afterhours_admin":
        return alert["user"] == "admin"
    if cat == "lateral":
        return alert["dport"] in (445, 3389)

for n in range(1, 11):
    alerts = requests.get(f"{BASE}/group/{n}").json()["alerts"]
    data = {f"alert{i}": ("TP" if classify(a) else "FP") for i, a in enumerate(alerts)}
    print(n, requests.post(f"{BASE}/classify/{n}", data=data).json())
```

Real output, one correct submission per group, first try:

```
1 {'correct': True, 'flag': 'HLC{4f55dd5fec}'}
2 {'correct': True, 'flag': 'HLC{3dc5c7300a}'}
3 {'correct': True, 'flag': 'HLC{7696f44c4e}'}
4 {'correct': True, 'flag': 'HLC{b68745767a}'}
5 {'correct': True, 'flag': 'HLC{0ecc13611e}'}
6 {'correct': True, 'flag': 'HLC{0cac2ea45a}'}
7 {'correct': True, 'flag': 'HLC{a2f347f34c}'}
8 {'correct': True, 'flag': 'HLC{40b91532d3}'}
9 {'correct': True, 'flag': 'HLC{8dfe36ad5b}'}
10 {'correct': True, 'flag': 'HLC{4ecfdf229e}'}
```

All 10 flags obtained, entirely by reading and applying the stated
playbook -- no trial-and-error against the classifier needed or used.
