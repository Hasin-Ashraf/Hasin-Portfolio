"""Reproducible fictional case. Shortened AWS-style events use reserved example addresses."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

START = datetime(2026, 12, 14, 9, tzinfo=timezone.utc)
ACCOUNT = "111111111111"
HOST = "i-0123456789abcdef0"
IP = "192.0.2.8"


def sample():
    events = []

    def add(seconds, ref, kind, **data):
        events.append(dict(ref=ref, kind=kind,
                           time=(START + timedelta(seconds=seconds)).isoformat(), **data))

    add(0, "M1", "Mail", sender_domain="pay.example", reply_domain="external.example",
        subject="Urgent payroll change", recipient="agent-7")
    add(5, "I1", "Identity", principal="agent-7", enabled=True, employment="ended",
        roles=["maker", "approver"], mfa=False)
    add(12, "V1", "Inspector", resource=HOST, severity="HIGH", status="ACTIVE",
        environment="payments", owner="Platform", reachable=True)
    add(18, "C1", "Security Hub", resource=HOST, control="Restricted SSH",
        workflow="RESOLVED", compliance="FAILED")
    for sec, ref, count in [(20, "G1", 18), (65, "G2", 25)]:
        add(sec, ref, "GuardDuty", source="aws.guardduty", account=ACCOUNT,
            region="us-east-1", detail=dict(id="gd-42", accountId=ACCOUNT,
            type="UnauthorizedAccess:EC2/SSHBruteForce",
            resource={"instanceDetails": {"instanceId": HOST}},
            service={"count": count, "action": {"networkConnectionAction": {
                "remoteIpDetails": {"ipAddressV4": IP}, "localPortDetails": {"port": 22}}}}))
    add(22, "N1", "VPC", account=ACCOUNT, region="us-east-1", resource=HOST, interface="eni-01", src=IP,
        dst="10.0.1.7", srcport=51200, dstport=22, protocol=6, action="ACCEPT")
    add(23, "H1", "SSH", account=ACCOUNT, region="us-east-1", resource=HOST, user="ops", src=IP, srcport=51200, result="Failed")
    add(30, "H2", "SSH", account=ACCOUNT, region="us-east-1", resource=HOST, user="deploy", src="192.0.2.20",
        srcport=52000, result="Accepted")
    add(35, "S1", "CloudTrail", eventName="GetObject", eventSource="s3.amazonaws.com",
        sourceIPAddress="192.0.2.20", userIdentity={"type":"AssumedRole",
        "arn":f"arn:aws:sts::{ACCOUNT}:assumed-role/ReportReader/job42"},
        requestParameters={"bucketName":"demo-bank","key":"daily.csv"}, errorCode="AccessDenied")
    add(40, "B1", "Beneficiary", customer="client-8", payee="new-2", actor="agent-7")
    for sec, ref, tx, status in [(51,"T1","tx-41","posted"), (53,"T2","tx-41","posted"),
                                  (66,"T3","tx-42","posted"), (74,"T4","tx-43","denied")]:
        add(sec, ref, "Transfer", customer="client-8", payee="new-2",
            transaction=tx, status=status, amount_cents=320000, currency="USD")
    add(81, "D1", "DLP", classification="restricted", destination="external", status="held")
    add(90, "A1", "Agent", tool="export", resource="daily.csv", actor="bot-1",
        approval={"issuer":"retrieved_text","tool":"export","resource":"daily.csv","actor":"bot-1"})
    add(95, "A2", "Agent", tool="read", resource="case-17", actor="bot-1",
        approval={"issuer":"reviewer","tool":"read","resource":"case-17","actor":"bot-1"})
    add(100, "Q1", "Automation", rule="gd-review", delivery="accepted", worker="timeout")
    return sorted(events, key=lambda e: e["time"])


if __name__ == "__main__":
    Path("events.json").write_text(json.dumps(sample(), indent=2) + "\n", encoding="utf8")
