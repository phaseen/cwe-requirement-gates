#!/usr/bin/env python3
"""Re-run the CWE pilot through Amazon Bedrock with a pinned model.

For each of the ten requirements and each repetition, the model gets ONE fresh
request (no history, no examples) asking for six Given-When-Then tests. The raw
reply, the full provider response, tokens and latency are saved.

    python3 run_pilot.py --preflight        # checks access to the model (~$0.001)
    python3 run_pilot.py                    # 30 requirements x 2 repetitions = 60 calls
    python3 run_pilot.py --model nova-pro   # second model (different vendor)
    python3 run_pilot.py --model-id <id>    # any other Bedrock model, e.g. a third vendor

Resumable: finished calls are skipped, so re-running after an error only
performs the missing ones.
"""

import argparse
import csv
import re
import hashlib
import json
import os
import pathlib
import sys
import time
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
REPS = 2

MODELS = {
    # key: (display name, Bedrock inference-profile id, temperature supported)
    "sonnet":   ("Claude Sonnet 5.5", "us.anthropic.claude-sonnet-5-5", False),
    "nova-pro": ("Amazon Nova Pro",   "us.amazon.nova-pro-v1:0",        True),
}

PROMPT = (
    "Write six test cases for the security requirement below, in Given-When-Then form.\n"
    "Return ONLY a JSON array of six objects, each with the keys \"given\", \"when\" and "
    "\"then\" (strings). No other text.\n\n"
    "Requirement: {text}"
)


def call(model_id, prompt, temp_ok, region):
    import boto3
    from botocore.config import Config
    client = boto3.client("bedrock-runtime", region_name=region,
                          config=Config(read_timeout=600, retries={"max_attempts": 3, "mode": "adaptive"}))
    infer = {"maxTokens": 8192}   # Nova Pro limit is 10000; Sonnet replies used at most 1,078 tokens, so the cap never binds
    if temp_ok:
        infer["temperature"] = 0.0
    t0 = time.perf_counter()
    resp = client.converse(modelId=model_id,
                           messages=[{"role": "user", "content": [{"text": prompt}]}],
                           inferenceConfig=infer)
    lat = time.perf_counter() - t0
    text = "\n".join(b["text"] for b in resp["output"]["message"]["content"] if "text" in b)
    return text, resp, lat


def parse_tests(text):
    s = text.strip()
    if s.startswith("```"):
        s = s.split("\n", 1)[1].rsplit("```", 1)[0]
    a, b = s.find("["), s.rfind("]")
    body = s[a:b + 1]
    try:
        tests = json.loads(body)
    except json.JSONDecodeError:
        # Some models escape characters JSON does not allow (e.g. "\<script\>").
        # Double any backslash that does not start a valid JSON escape, then retry.
        tests = json.loads(re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', body))
    if not (isinstance(tests, list) and all({"given", "when", "then"} <= set(t) for t in tests)):
        raise ValueError("reply is not a list of given/when/then objects")
    return tests


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", choices=MODELS, default="sonnet")
    ap.add_argument("--model-id", help="any other Bedrock model/profile id (overrides --model)")
    ap.add_argument("--reps", type=int, default=REPS)
    ap.add_argument("--preflight", action="store_true")
    args = ap.parse_args()
    if args.model_id:
        key, (name, mid, temp_ok) = args.model_id.split(":")[0].split(".")[-1], (args.model_id, args.model_id, "anthropic" not in args.model_id)
    else:
        key, (name, mid, temp_ok) = args.model, MODELS[args.model]
    reps = args.reps
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-2"

    if args.preflight:
        try:
            text, _, lat = call(mid, "Reply with the word OK.", temp_ok, region)
            print(f"OK  {name} ({mid}) in {region}: {text.strip()[:20]!r}, {lat:.1f}s")
        except Exception as e:
            sys.exit(f"FAIL {name} ({mid}) in {region}: {e}")
        return

    reqs = json.loads((HERE / "requirements.json").read_text())["requirements"]
    out = HERE / "runs" / key
    (out / "raw").mkdir(parents=True, exist_ok=True)
    (out / "provider").mkdir(exist_ok=True)
    log = out / "calls.csv"
    fields = ["req_id", "cwe", "condition", "rep", "model", "model_id", "started_utc",
              "input_tokens", "output_tokens", "stop_reason", "latency_sec", "n_tests",
              "prompt_sha256", "error"]
    new = not log.exists()
    with log.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        for rep in range(1, reps + 1):
            for r in reqs:
                stem = f"{r['id']}__rep{rep}"
                if (out / "raw" / f"{stem}.txt").exists():
                    continue
                prompt = PROMPT.format(text=r["text"])
                row = {"req_id": r["id"], "cwe": r["cwe"], "condition": r["condition"], "rep": rep,
                       "model": name, "model_id": mid,
                       "started_utc": datetime.now(timezone.utc).isoformat(),
                       "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest()}
                print(f"{stem} ...", flush=True)
                try:
                    text, resp, lat = call(mid, prompt, temp_ok, region)
                except Exception as e:
                    print(f"   ERROR {e}", flush=True)
                    row["error"] = str(e)[:300]
                    w.writerow(row)
                    f.flush()
                    continue
                # save the reply BEFORE parsing, so no reply is ever lost
                (out / "raw" / f"{stem}.txt").write_text(text)
                resp.pop("ResponseMetadata", None)
                (out / "provider" / f"{stem}.json").write_text(json.dumps(resp, default=str, indent=1))
                try:
                    n = len(parse_tests(text))
                except Exception as e:
                    print(f"   PARSE ERROR (reply kept) {e}", flush=True)
                    n = 0
                u = resp["usage"]
                row.update(input_tokens=u["inputTokens"], output_tokens=u["outputTokens"],
                           stop_reason=resp.get("stopReason", ""), latency_sec=round(lat, 2),
                           n_tests=n, error="")
                w.writerow(row)
                f.flush()
    (out / f"run_meta_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json").write_text(json.dumps({
        "model": name, "model_id": mid, "region": region, "repetitions": reps,
        "temperature": 0.0 if temp_ok else "model default (not settable)",
        "prompt_template": PROMPT, "finished_utc": datetime.now(timezone.utc).isoformat()}, indent=2))
    done = len(list((out / "raw").glob("*.txt")))
    print(f"\n{done}/{reps * len(reqs)} replies saved in {out / 'raw'}")


if __name__ == "__main__":
    main()
