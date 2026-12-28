"""Compare input bytes and replayed decisions against a trusted reference report."""
import hashlib
import json
from investigate import ROOT, analyze


def matches(source, report):
    data = source.read_bytes()
    reference = json.loads(report.read_bytes())
    return (reference.pop("sha256") == hashlib.sha256(data).hexdigest()
            and reference == analyze(json.loads(data)))


if __name__ == "__main__":
    if not matches(ROOT/"events.json", ROOT/"demo/report.json"):
        raise SystemExit("Mismatch: inspect changes before regenerating the reference.")
    print("Source digest and replay match the saved report.")
