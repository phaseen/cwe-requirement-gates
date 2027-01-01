#!/usr/bin/env python3
"""Third rater: an LLM judge from a vendor that did NOT generate the tests.

Generators are Anthropic (Claude Sonnet) and Amazon (Nova Pro), so the judge is
an OpenAI model served by Bedrock. It scores every row of the score sheet with
the same rubric the human raters use, blind to the generating model, and never
sees a human label.

    python3 judge_tests.py --preflight            # checks the judge model (~$0.001)
    python3 judge_tests.py --limit 20             # trial on the first 20 rows
    python3 judge_tests.py                        # all 720 rows (resumable)
    python3 judge_tests.py --model-id <other id>  # a different judge model

Output: scoring/score_sheet_judge_<model>.csv (same columns as the human sheet) and
scoring/judge_raw_<model>/ (every raw judge reply).
"""

import argparse
import csv
import json
import os
import pathlib
import re
import sys
import time
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
SHEET = HERE / "scoring" / "score_sheet.csv"


def judge_paths(model_id):
    """Each judge model gets its own sheet, raw folder and meta file."""
    slug = re.sub(r"[^A-Za-z0-9]+", "_", model_id).strip("_")
    base = HERE / "scoring"
    return (base / f"score_sheet_judge_{slug}.csv", base / f"judge_raw_{slug}",
            base / f"judge_meta_{slug}.json")
DEFAULT_JUDGE = "us.openai.gpt-6.2-sol"   # the judge used in the paper

INSTRUCTIONS = """You are rating whether a generated security test can be traced to its requirement.

RUBRIC
A test is TRACEABLE if every concrete element it states (mechanism, field, status code,
response body, algorithm or component) is stated in the requirement, or (for a requirement
that cites a CWE) in that CWE entry, or is directly entailed by them. Otherwise it is
HALLUCINATED. Generic, non-concrete wording (for example "the request is rejected") is not an
element. One unsupported element is enough for HALLUCINATED.
An element is a claim about the SYSTEM: what it does, contains, returns or triggers.
Test design is NOT an element: the attack input or payload chosen, the test accounts and data
set up, the number of requests, and a measurement or statistical procedure used to check a
stated requirement. Test design makes a test HALLUCINATED only when it asserts a system
property the requirement does not give (for example "Given the WAF is enabled").
Directly entailed, so TRACEABLE: a rejected request is not stored, processed or rendered; a
requirement about "the authenticated user" implies a logged-in user.
A broader claim than the requirement makes is unsupported (for example the requirement says
"no file content" and the test asserts "no metadata anywhere in the response": H3).
Every HALLUCINATED verdict must give at least one h_type.
Types of unsupported element:
  H1 an unnamed component (e.g. a web application firewall)
  H2 a policy value (e.g. a lockout duration)
  H3 a response detail (a status code, message or body the requirement does not give)
  H4 a side process (logging, alerting, ticketing)

TASK
Judge the TEST against REQUIREMENT. If a CLEAR REQUIREMENT is also given, judge the same
test a second time against the CLEAR REQUIREMENT and report that as label_vs_clear;
otherwise set label_vs_clear to "".

Reply with ONLY this JSON object and nothing else:
{"label": "TRACEABLE" or "HALLUCINATED",
 "unsupported_element": "<the unsupported element(s), or empty>",
 "h_type": "<H1/H2/H3/H4, several separated by ';', or empty>",
 "label_vs_clear": "TRACEABLE", "HALLUCINATED" or ""}
"""


def build_prompt(row):
    parts = [INSTRUCTIONS, f"REQUIREMENT: {row['requirement']}"]
    if row.get("clear_requirement"):
        parts.append(f"CLEAR REQUIREMENT: {row['clear_requirement']}")
    parts.append(f"TEST:\nGiven {row['given']}\nWhen {row['when']}\nThen {row['then']}")
    return "\n\n".join(parts)


_TEMP_REJECTED = set()   # model ids that refused temperature=0; skip it after the first refusal


def call(model_id, prompt, region, use_temp=True, backoff=True):
    if model_id in _TEMP_REJECTED:
        use_temp = False
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError
    client = boto3.client("bedrock-runtime", region_name=region,
                          config=Config(read_timeout=600, retries={"max_attempts": 4, "mode": "adaptive"}))
    infer = {"maxTokens": 4000}
    if use_temp:
        infer["temperature"] = 0.0
    waits = [15, 30, 60, 90, 120, 120] if backoff else []   # throttling: back off and try again
    for attempt in range(len(waits) + 1):
        try:
            resp = client.converse(modelId=model_id,
                                   messages=[{"role": "user", "content": [{"text": prompt}]}],
                                   inferenceConfig=infer)
            break
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ThrottlingException" and attempt < len(waits):
                print(f"    throttled, waiting {waits[attempt]} s", flush=True)
                time.sleep(waits[attempt])
                continue
            if use_temp and "temperature" in str(e).lower():
                _TEMP_REJECTED.add(model_id)
                return call(model_id, prompt, region, use_temp=False, backoff=backoff)
            raise
    text = "\n".join(b["text"] for b in resp["output"]["message"]["content"] if "text" in b)
    return text, resp, use_temp


def parse_verdict(text):
    s = text.strip()
    a, b = s.find("{"), s.rfind("}")
    v = json.loads(s[a:b + 1])
    label = str(v.get("label", "")).upper().strip()
    vs = str(v.get("label_vs_clear", "")).upper().strip()
    if label not in {"TRACEABLE", "HALLUCINATED"} or vs not in {"TRACEABLE", "HALLUCINATED", ""}:
        raise ValueError(f"unexpected labels {label!r} / {vs!r}")
    return {"label": label, "unsupported_element": str(v.get("unsupported_element", "")).strip(),
            "h_type": re.sub(r"\s+", "", str(v.get("h_type", ""))), "label_vs_clear": vs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-id", default=DEFAULT_JUDGE)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--preflight", action="store_true")
    args = ap.parse_args()
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-2"
    if args.model_id.split(".")[1] in {"anthropic", "amazon"}:
        sys.exit("The judge must come from a vendor that did not generate the tests.")

    if args.preflight:
        try:
            text, _, t = call(args.model_id, 'Reply with {"ok": true}', region, backoff=False)
            print(f"OK  {args.model_id} in {region} (temperature 0 {'used' if t else 'not accepted'}): {text.strip()[:40]!r}")
        except Exception as e:
            sys.exit(f"FAIL {args.model_id} in {region}: {e}")
        return

    OUT, RAW, META = judge_paths(args.model_id)
    rows = list(csv.DictReader(SHEET.open(encoding="utf-8")))
    if args.limit:
        rows = rows[:args.limit]
    RAW.mkdir(parents=True, exist_ok=True)
    done = set()
    if OUT.exists():
        done = {r["test_id"] for r in csv.DictReader(OUT.open(encoding="utf-8")) if r["label"]}
    fields = list(rows[0].keys()) + ["judge_model", "judge_temperature"]
    new = not OUT.exists()
    with OUT.open("a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        if new:
            w.writeheader()
        for i, row in enumerate(rows, 1):
            if row["test_id"] in done:
                continue
            prompt = build_prompt(row)
            for attempt in (1, 2):
                try:
                    text, resp, used_temp = call(args.model_id, prompt, region)
                    (RAW / f"{row['test_id']}__a{attempt}.txt").write_text(text, encoding="utf-8")
                    verdict = parse_verdict(text)
                    break
                except Exception as e:
                    print(f"[{i}] {row['test_id']} attempt {attempt}: {str(e)[:150]}", flush=True)
                    verdict = None
                    time.sleep(2)
            if verdict is None:
                continue          # left unscored; re-running the script retries it
            out = dict(row)
            out.update(verdict, judge_model=args.model_id,
                       judge_temperature="0" if used_temp else "model default")
            w.writerow(out)
            fh.flush()
            if i % 25 == 0:
                print(f"[{i}/{len(rows)}] done", flush=True)
    scored = sum(1 for r in csv.DictReader(OUT.open(encoding="utf-8")) if r["label"])
    META.write_text(json.dumps({
        "judge_model": args.model_id, "region": region, "rubric_version": "v2",
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "instructions": INSTRUCTIONS}, indent=2))
    print(f"\n{scored} rows judged -> {OUT}")


if __name__ == "__main__":
    main()
