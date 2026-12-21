#!/usr/bin/env python3
"""Farwatch -- Legendary tier: Alert Queue. Flask app serving a stated
5-rule playbook and 10 groups of 5 alerts each. The player classifies
every alert in a group as TP/FP strictly per the playbook; 5/5 correct
in a group reveals that group's flag."""
import os
import sys

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

import scenario  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html", playbook=scenario.PLAYBOOK, questions=scenario.QUESTIONS)


@app.route("/playbook")
def playbook():
    return scenario.PLAYBOOK, 200, {"Content-Type": "text/plain"}


@app.route("/group/<int:n>")
def group(n):
    if n not in scenario.GROUPS:
        return jsonify({"error": "no such group"}), 404
    return jsonify({"alerts": scenario.GROUPS[n]})


@app.route("/classify/<int:n>", methods=["POST"])
def classify(n):
    if n not in scenario.GROUPS:
        return jsonify({"error": "no such group"}), 404
    truth = scenario.TRUTH[n]
    submitted = []
    for i in range(5):
        v = request.form.get(f"alert{i}", "").strip().upper()
        submitted.append(v == "TP")
    if submitted == list(truth):
        return jsonify({"correct": True, "flag": flag(n)})
    correct_count = sum(1 for a, b in zip(submitted, truth) if a == b)
    return jsonify({"correct": False, "detail": f"{correct_count}/5 correct"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
