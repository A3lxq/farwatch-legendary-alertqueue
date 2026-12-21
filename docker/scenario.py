"""
Deterministic scenario generator for farwatch-legendary-alertqueue.

A stated playbook (5 rules) + 10 groups of 5 alerts each. Each alert
belongs to one playbook category; ground truth is computed by
literally applying that category's stated rule. The player must
classify every alert in a group as TP or FP correctly (5/5) to get
that group's flag -- testing accurate, sustained application of
already-known criteria under volume, not new detection-rule-writing
(that's the Master-tier box's job).
"""
import random

random.seed(20261224)

PLAYBOOK = """\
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
"""


def _sqli_alert():
    status = random.choice([200, 200, 403, 404])
    verdict = status == 200
    return {"category": "sqli", "ip": f"203.0.113.{random.randint(1,250)}",
            "path": "/search", "status": status}, verdict


def _scanner_ua_alert():
    in_qa = random.random() < 0.5
    ip = f"192.0.2.{random.randint(1,250)}" if in_qa else f"198.51.100.{random.randint(1,250)}"
    verdict = not in_qa
    return {"category": "scanner_ua", "ip": ip, "ua": "sqlmap/1.7"}, verdict


def _portscan_alert():
    n = random.choice([3, 5, 9, 22, 35, 50])
    verdict = n >= 20
    return {"category": "portscan", "ip": f"10.5.0.{random.randint(1,250)}", "distinct_ports": n}, verdict


def _afterhours_admin_alert():
    user = random.choice(["admin", "admin", "jsmith", "mrodriguez"])
    verdict = user == "admin"
    return {"category": "afterhours_admin", "ip": f"10.5.1.{random.randint(1,250)}", "user": user, "hour": 2}, verdict


def _lateral_alert():
    port = random.choice([445, 3389, 445, 80, 8080])
    verdict = port in (445, 3389)
    return {"category": "lateral", "ip": f"10.5.2.{random.randint(1,250)}", "dport": port}, verdict


GENERATORS = [_sqli_alert, _scanner_ua_alert, _portscan_alert, _afterhours_admin_alert, _lateral_alert]


def _build_group():
    alerts, verdicts = [], []
    for _ in range(5):
        alert, verdict = random.choice(GENERATORS)()
        alerts.append(alert)
        verdicts.append(verdict)
    return alerts, verdicts


def _build_all():
    groups = {}
    truth = {}
    for n in range(1, 11):
        alerts, verdicts = _build_group()
        groups[n] = alerts
        truth[n] = verdicts
    return groups, truth


GROUPS, TRUTH = _build_all()

QUESTIONS = {
    n: f"Classify all 5 alerts in group {n} as TP or FP, strictly per the playbook above."
    for n in range(1, 11)
}
