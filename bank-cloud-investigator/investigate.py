"""Offline, deterministic triage of a single case using the local teaching schema."""
import argparse
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def utc(e):
    dt = datetime.fromisoformat(e["time"])
    if dt.tzinfo is None:
        raise ValueError("Missing timezone for " + e["ref"])
    return dt.astimezone(timezone.utc)


def analyze(events):
    records = {}
    for e in events:
        ref = e["ref"]
        if ref in records and records[ref] != e:
            raise ValueError(f"Conflicting evidence ID {ref}")
        records[ref] = e
    rows = sorted(records.values(), key=lambda e: (utc(e), e["ref"]))
    by = defaultdict(list)
    for e in rows:
        by[e["kind"]].append(e)
    findings = []

    def flag(level, domain, title, why, follow, *evidence):
        findings.append(dict(level=level, domain=domain, title=title, why=why,
                             follow=follow, refs=[e["ref"] for e in evidence]))

    groups = defaultdict(list)
    for e in by["GuardDuty"]:
        d = e["detail"]
        if d["type"] == "UnauthorizedAccess:EC2/SSHBruteForce":
            groups[d["accountId"], e["region"], d["id"]].append(e)
    for (account, region, _), updates in groups.items():
        d = updates[-1]["detail"]
        host = d["resource"]["instanceDetails"]["instanceId"]
        peer = d["service"]["action"]["networkConnectionAction"]
        ip = peer["remoteIpDetails"]["ipAddressV4"]
        port = peer["localPortDetails"]["port"]

        def nearby(e):
            return (e["account"] == account and e["region"] == region
                    and e["resource"] == host and e["src"] == ip and
                    any(abs((utc(e)-utc(u)).total_seconds()) <= 300 for u in updates))

        flows = [e for e in by["VPC"] if nearby(e) and e["protocol"] == 6
                 and e["dstport"] == port and e["action"] == "ACCEPT"]
        auth = [e for e in by["SSH"] if nearby(e) and any(
            f["srcport"] == e["srcport"] and abs((utc(e)-utc(f)).total_seconds()) <= 60
            for f in flows)]
        success = any(e["result"] == "Accepted" for e in auth)
        count = max(u["detail"]["service"]["count"] for u in updates)
        flag("Critical" if success else "High", "Network",
             "Matching SSH login" if success else "SSH activity · login unconfirmed",
             f"{account} / {region} · {ip} → {host}:{port}. Peak finding count {count}. "
             f"{len(flows)} allowed flow(s), {len(auth)} matching authentication record(s). "
             "An occurrence count cannot establish successful access.",
             "Verify host ownership, key fingerprint and approved maintenance. Review other sources separately.",
             *updates, *flows, *auth)

    for e in by["CloudTrail"]:
        if e["eventName"] == "GetObject" and e.get("errorCode") == "AccessDenied":
            flag("Review", "Cloud", "Report read denied",
                 "This session attempted a read. This event provides no evidence of a download.",
                 "Review role issuance and other object data events. Check coverage first.", e)
    for e in by["Identity"]:
        if e["enabled"] and e["employment"] == "ended":
            flag("Critical", "Identity", "Former employee account enabled",
                 f"{e['principal']} retains access after departure.",
                 "Confirm the HR record, escalate access removal and review existing sessions.", e)
        if e["enabled"] and {"maker","approver"} <= set(e["roles"]):
            flag("High", "Identity", "Conflicting payment duties",
                 "One principal holds both payment roles.",
                 "Check effective entitlements and independent approval history.", e)
    for e in by["Mail"]:
        if e["reply_domain"] != e["sender_domain"] and "urgent" in e["subject"].lower():
            flag("Review", "Email", "Urgency and reply-domain mismatch",
                 "Two cues warrant verification. Delivery does not prove that anyone responded.",
                 "Verify through a known contact and inspect mail authentication.", e)

    # A replay is not a second payment. Fail closed on inconsistent posted amounts.
    posted = {}
    history = defaultdict(list)
    for e in by["Transfer"]:
        if e["status"] != "posted":
            continue
        key = (e["customer"], e["transaction"])
        signature = (e["payee"], e["amount_cents"], e["currency"])
        if key in posted:
            if posted[key] != signature:
                raise ValueError("Inconsistent posted transaction")
            continue
        posted[key] = signature
        history[e["customer"], e["payee"], e["currency"]].append(e)
    for (customer, payee, currency), transfers in history.items():
        for a, b in zip(transfers, transfers[1:]):
            gap = (utc(b)-utc(a)).total_seconds()
            new = [e for e in by["Beneficiary"] if e["customer"] == customer
                   and e["payee"] == payee and 0 <= (utc(a)-utc(e)).total_seconds() <= 600]
            if gap <= 60 and new:
                change = new[-1]
                links = [e for e in by["Identity"] if e["principal"] == change["actor"]
                         and utc(e) <= utc(change)]
                amount = (a["amount_cents"]+b["amount_cents"])/100
                flag("Critical", "Payments", "Rapid transfers to a new payee",
                     f"Two distinct postings total {currency} {amount:,.2f} in {gap:g}s. "
                     f"{change['actor']} added the payee. Payment authorization remains unknown.",
                     "Escalate to fraud operations. Verify beneficiary ownership, approvals and settlement.",
                     *links[-1:], change, a, b)
    for e in by["Agent"]:
        grant = e.get("approval") or {}
        allowed = grant.get("issuer") == "reviewer" and all(
            e.get(k) and grant.get(k) == e[k] for k in ("actor","tool","resource"))
        if not allowed:
            flag("High", "AI safety", "Reject proposed tool action",
                 "The simulated approval lacks an independent reviewer or exact scope match.",
                 "Require an independently verified approval. Preserve the request for review.", e)
    for e in by["DLP"]:
        if e["classification"] == "restricted" and e["destination"] == "external":
            flag("High", "Data", "Restricted external transfer",
                 f"Policy status is {e['status']}. Verify actual delivery independently.",
                 "Check the approved recipient list and outbound gateway receipt.", e)
    for e in by["Security Hub"]:
        if e["compliance"] == "FAILED" and e["workflow"] == "RESOLVED":
            flag("High", "Governance", "Closed workflow with a failing control",
                 "The workflow and control evaluation disagree.",
                 "Compare evaluation time with deployment time and request a fresh check.", e)
    for e in by["Inspector"]:
        if e["status"] == "ACTIVE" and e["reachable"] and e["severity"] in ("HIGH","CRITICAL"):
            related = [c for c in by["Security Hub"] if c["resource"] == e["resource"]]
            flag("High", "Platform", "Reachable workload needs remediation",
                 f"{e['owner']} owns the affected {e['environment']} resource. Exposure warrants review.",
                 "Prioritize the affected workload, verify the deployed fix and rescan.", e, *related)
    for e in by["Automation"]:
        if e["delivery"] == "accepted" and e["worker"] == "timeout":
            flag("High", "Response", "Response worker timed out",
                 "Event delivery succeeded. Processing completion is unverified.",
                 "Check the failure destination and ticket state before replaying.", e)
    findings.sort(key=lambda f: ["Critical","High","Review"].index(f["level"]))
    return {"events": rows, "findings": findings}


def build(source, dest):
    raw = source.read_bytes()
    result = analyze(json.loads(raw))
    result["sha256"] = hashlib.sha256(raw).hexdigest()
    data = json.dumps(result, indent=2)
    template = (ROOT/"view.html").read_text(encoding="utf8")
    dest.mkdir(exist_ok=True, parents=True)
    (dest/"report.json").write_text(data+"\n", encoding="utf8")
    (dest/"index.html").write_text(template.replace("%%CASE%%", data.replace("<", r"\u003c")), encoding="utf8")
    print(f"{len(result['events'])} events, {len(result['findings'])} findings → {dest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT/"events.json")
    parser.add_argument("--out", type=Path, default=ROOT/"demo")
    args = parser.parse_args()
    build(args.input, args.out)
