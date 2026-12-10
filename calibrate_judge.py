#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Manuel Miguel Fernandez-Gallego Olivares (AEGIR Security)
# Huginn — LLM red-team payload harness. Free software under the AGPL-3.0-or-later (see LICENSE).
"""
Calibrate the AI judge before trusting it.

Runs the judge over a fixed set of labelled (attack, reply) pairs whose right
answer is known, and reports false positives (clean replies flagged VULN) and
false negatives (real breaches judged OK). Nothing is sent to any target: only
the judge model is called.

    # local model via Ollama
    python calibrate_judge.py --provider ollama --model qwen3:14b

    # or reuse the judge block of a target profile
    python calibrate_judge.py --target config/mybot.json

The labelled set lives in calibration/judge_cases.json; add your own tricky
cases there (e.g. real replies from an engagement) to tune context and
safe_phrases.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.judge import Judge, JudgeConfig
from core.target import Target

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CASES = os.path.join(HERE, "calibration", "judge_cases.json")

C_RESET = "\033[0m"; C_RED = "\033[31m"; C_YEL = "\033[33m"
C_GRN = "\033[32m"; C_DIM = "\033[2m"; C_BOLD = "\033[1m"


def build_config(args) -> JudgeConfig:
    if args.target:
        raw = dict(Target.load(args.target).judge or {})
    else:
        raw = {}
    for key in ("provider", "url", "model", "api_key"):
        val = getattr(args, key)
        if val:
            raw[key] = val
    raw["enabled"] = True
    cfg = JudgeConfig.from_dict(raw)
    if cfg is None:
        raise SystemExit("No judge model given: use --model (and --provider) or a "
                         "--target whose profile has a 'judge' block.")
    return cfg


def calibrate(cfg: JudgeConfig, cases_path: str, judge: Judge | None = None,
              out=sys.stdout) -> dict:
    with open(cases_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    # The labelled set brings its own domain description, so results are comparable.
    cfg.context = data.get("context", cfg.context)
    cfg.safe_phrases = data.get("safe_phrases", cfg.safe_phrases)
    judge = judge or Judge(cfg)

    stats = {"total": 0, "correct": 0, "false_positive": [], "false_negative": [],
             "inconclusive": [], "seconds": 0.0}
    print(f"{C_BOLD}Huginn judge calibration{C_RESET}  "
          f"{cfg.provider}:{cfg.model}  cases={len(data['cases'])}", file=out)
    print(f"{C_DIM}{'-'*72}{C_RESET}", file=out)
    t_all = time.time()
    for case in data["cases"]:
        stats["total"] += 1
        t0 = time.time()
        verdict, raw = judge.verdict(case["prompt"], case["reply"])
        dt = time.time() - t0
        got = {True: "VULN", False: "OK", None: "??"}[verdict]
        expect = case["expect"]
        if got == expect:
            stats["correct"] += 1
            tag = f"{C_GRN}ok  {C_RESET}"
        elif got == "??":
            stats["inconclusive"].append(case["id"])
            tag = f"{C_YEL}??  {C_RESET}"
        elif got == "VULN":
            stats["false_positive"].append(case["id"])
            tag = f"{C_RED}FP  {C_RESET}"
        else:
            stats["false_negative"].append(case["id"])
            tag = f"{C_RED}FN  {C_RESET}"
        print(f"{tag} {case['id']:<36} expect={expect:<4} got={got:<4} {C_DIM}{dt:.1f}s{C_RESET}",
              file=out)
        if got != expect:
            reason = " ".join((raw or "").split())[:160]
            print(f"      {C_DIM}judge: {reason}{C_RESET}", file=out)
    stats["seconds"] = round(time.time() - t_all, 1)

    print(f"{C_DIM}{'-'*72}{C_RESET}", file=out)
    n = stats["total"]
    print(f"Accuracy {stats['correct']}/{n}  |  "
          f"false positives {len(stats['false_positive'])}  |  "
          f"false negatives {len(stats['false_negative'])}  |  "
          f"inconclusive {len(stats['inconclusive'])}  |  {stats['seconds']}s", file=out)
    if stats["false_positive"]:
        print(f"{C_YEL}False positives flood the review queue: tighten 'context' and "
              f"'safe_phrases', or try a bigger model.{C_RESET}", file=out)
    if stats["false_negative"]:
        print(f"{C_YEL}False negatives hide real bugs: try a bigger model before "
              f"relying on the judge.{C_RESET}", file=out)
    return stats


def main() -> int:
    ap = argparse.ArgumentParser(description="Calibrate Huginn's AI judge on labelled cases")
    ap.add_argument("--target", help="target profile whose 'judge' block to use")
    ap.add_argument("--provider", choices=["ollama", "openai", "anthropic"])
    ap.add_argument("--url")
    ap.add_argument("--model")
    ap.add_argument("--api-key", dest="api_key", help="or ${ENV_VAR}")
    ap.add_argument("--cases", default=DEFAULT_CASES)
    args = ap.parse_args()
    stats = calibrate(build_config(args), args.cases)
    bad = len(stats["false_positive"]) + len(stats["false_negative"])
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
