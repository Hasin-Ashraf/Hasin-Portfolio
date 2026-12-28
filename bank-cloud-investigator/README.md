# Bank Cloud Investigator

**Hasin Ashraf Rana** · Python 3.10+ · JavaScript · Offline security engineering simulation

[Open the interactive case](demo/index.html) · [Evidence](events.json) · [Decisions](demo/report.json) · [Tests](test_investigate.py)

A payments analyst sees two postings just 15 seconds apart. An SSH alert arrives around the same time. A reporting role tries to read a settlement file. Can the evidence connect all three?

The application turns 19 fictional events into 11 review findings. Every finding links to its source records and suggests a next check. The exercise is designed to separate a credible lead from a claim that the records cannot support.

## Try it in two minutes

Open **demo/index.html** locally in a browser. No installation, AWS account or network access is needed.

1. Filter to **Critical** and open **Rapid transfers to a new payee**. Two distinct postings total $6,400. T2 repeats T1 and T4 was denied. Check I1 and B1 to see which principal registered the beneficiary. The evidence does not establish who authorized the payments.
2. Switch to **Timeline** and search for **192.0.2.8**. The network allowed the traffic. H1 shows a failed login. Clear the search and open H2 to see why the accepted login belongs to a different source.
3. Search for **S1**. The object read was denied. The shared IP with H2 is a lead. A session issuance record would help test attribution.
4. Return to **Findings**, reset priority and search for **A1**. A simulated agent proposes an export using retrieved text as authority. Compare A2 on the timeline to see a scoped approval.
5. Open Q1. Delivery was accepted but the worker timed out. Check the case store before replaying work.

## Reproduce the analysis

Run these from this directory using Python 3.10 or later. Only the standard library is required.

~~~sh
python -m unittest -v
python verify.py
python investigate.py --input events.json --out replay
~~~

The last command writes a portable HTML dashboard and machine-readable JSON. To try a counterfactual, copy events.json and change H1's result to Accepted. Pass the copy to --input. The network finding moves from High to Critical. This confirms a matching login while leaving its authorization unresolved.

Running scenario.py recreates events.json. Running investigate.py without arguments overwrites the demo. Verify the reference first. The SHA-256 comparison detects changes relative to a trusted copy. Anyone able to replace both files can also replace the digest.

## Engineering decisions

| Area | Implemented behavior | Remaining analyst decision |
| --- | --- | --- |
| Incident response | Group GuardDuty updates by account, Region and finding ID. Use the peak count. Join host and network records within five minutes of an update and pair source ports within one minute. | Confirm user and key ownership. |
| Cloud and platform | Inspect denied CloudTrail reads, reachable Inspector findings and failed Security Hub checks with resolved workflows. | Establish effective exposure and review fresh evaluations. |
| Identity and fraud | Flag enabled leavers and overlapping duties. Compare adjacent unique posted transactions for the same customer, payee and currency within 60 seconds of each other. Require beneficiary creation within ten minutes before the first posting. | Verify customer intent and settlement with fraud operations. |
| AI and application controls | Compare actor, tool and resource to a simulated reviewer grant. Flag untrusted or mismatched approvals. | Independently validate reviewer identity and grant freshness. |
| Email and data protection | Combine urgency with reply-domain mismatch and flag restricted outbound attempts. | Verify actual recipient and delivery. |
| Forensics and automation | Deduplicate evidence IDs, reject conflicts, replay the report, distinguish dispatch from worker completion. | Preserve originals and check downstream state. |

## Scope and limits

This is an original teaching scenario. It contains no bank data, employer records or credentials. AWS-style excerpts are shortened and enriched with fictional inventory fields. Use scenario.py as the input contract. The parser assumes trusted, structurally valid single-case fixtures. The report embeds all input records. Keep it limited to synthetic data.

The local rules produce review decisions only. There is no live AWS connection, model invocation, real authorization service or payment action. The time windows are illustrative. Real deployments would need authenticated inputs, schema validation, independent evidence retention, tuned thresholds, pagination, delivery monitoring and human approval. The classifications describe this fixture and provide no estimate of real-world detection accuracy.
