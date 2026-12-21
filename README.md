# Farwatch -- Alert Queue (Legendary tier)

![banner](banner.jpeg)

**Difficulty: Legendary tier.** Seventh box of **Farwatch**. No live
exploitation -- this box tests sustained, accurate judgment under
volume rather than discovery of new detection logic.

You're given an explicit 5-rule playbook up front (also at
`/playbook`). 10 groups of 5 alerts each; classify every alert in a
group as TP or FP strictly per the stated rules -- 5/5 correct reveals
that group's flag. The point isn't finding the pattern (that's the
Master-tier box); it's applying known criteria correctly and
consistently across a whole queue, the way a real SOC analyst has to.

> See [`STORY.md`](STORY.md) for the case file.

## Running it

Built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
backend) -- pulled in as a git submodule under
`boxes-src/farwatch-legendary-alertqueue/`.

```bash
docker build -t ctf-boxes/farwatch-legendary-alertqueue:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/farwatch-legendary-alertqueue:latest
```
Then visit `http://localhost:5000/`.

Also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flags

10 scoring flags, no decoys. `HLC{HMAC-SHA256(secret,
"farwatch-legendary-alertqueue:<n>")[:10]}`. Live orchestrator injects
a fresh per-team `CTF_SECRET`; the VM/OVA uses one fixed secret in
`organizer/release-secret.txt` (gitignored) -- check with
`organizer/verify.py`.
