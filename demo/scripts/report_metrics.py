#!/usr/bin/env python3
"""Prints the on-camera SQLite execution, cached recipe hit, token share, and USD cost scorecard.

Includes both actual metered cloud spend AND public Frontier API list-price equivalent
($3.00 / 1M prompt tokens, $15.00 / 1M output tokens reference benchmark) so flat-rate
CLI seat usage and $0 local GPU execution savings are both clearly quantified.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sqlite3
import sys
from pathlib import Path

FRONTIER_LIST_IN_PER_M = 3.00
FRONTIER_LIST_OUT_PER_M = 15.00


def resolve_since(raw: str) -> str:
    val = raw.strip().lower()
    now = dt.datetime.now(dt.timezone.utc)
    if val in ("today", "day", "24h"):
        return (now - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if val.endswith("h") and val[:-1].isdigit():
        return (now - dt.timedelta(hours=int(val[:-1]))).strftime("%Y-%m-%dT%H:%M:%SZ")
    if val.endswith("m") and val[:-1].isdigit():
        return (now - dt.timedelta(minutes=int(val[:-1]))).strftime("%Y-%m-%dT%H:%M:%SZ")
    if val == "all":
        return "1970-01-01T00:00:00Z"
    return raw.strip()


def list_price_equiv(prompt_toks: int, out_toks: int) -> float:
    return (prompt_toks / 1_000_000.0) * FRONTIER_LIST_IN_PER_M + (out_toks / 1_000_000.0) * FRONTIER_LIST_OUT_PER_M


def main() -> None:
    parser = argparse.ArgumentParser(description="Query SQLite store.db for demo cost, recipe cache, & local token share telemetry.")
    parser.add_argument(
        "--db",
        default=os.path.expanduser(os.environ.get("GALT_HOME", "~/.config/galt") + "/store.db"),
        help="Path to SQLite store.db",
    )
    parser.add_argument(
        "--since",
        default="24h",
        help="UTC ISO-8601 timestamp or relative window like 2h, 45m, today, all (default: 24h)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    db_path = Path(args.db)
    if not db_path.is_file():
        sys.stderr.write(f"ERROR: SQLite store not found at {db_path}\n")
        sys.exit(1)

    since_iso = resolve_since(args.since)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row

    rows = conn.execute(
        """
        SELECT e.provider_id,
               e.model_name,
               e.task_tier,
               e.tos_class,
               COUNT(*) AS runs,
               SUM(CASE WHEN EXISTS (SELECT 1 FROM execution_recipes er WHERE er.execution_id = e.id) THEN 1 ELSE 0 END) AS cache_assisted_runs,
               COALESCE(SUM(e.prompt_tokens), 0) AS prompt_tokens,
               COALESCE(SUM(e.output_tokens), 0) AS output_tokens,
               ROUND(COALESCE(SUM(e.latency_ms), 0) / 1000.0, 1) AS active_sec,
               ROUND(COALESCE(SUM(e.est_cost_usd), 0.0), 4) AS cost_usd
        FROM executions e
        WHERE e.created_at >= ?
        GROUP BY e.provider_id, e.model_name, e.task_tier, e.tos_class
        ORDER BY (COALESCE(SUM(e.prompt_tokens), 0) + COALESCE(SUM(e.output_tokens), 0)) DESC
        """,
        (since_iso,),
    ).fetchall()

    recipe_stats = conn.execute(
        """
        SELECT COUNT(*) AS total_active,
               COALESCE(SUM(CASE WHEN verified_pass = 1 THEN 1 ELSE 0 END), 0) AS verified_recipes,
               COALESCE(SUM(use_count), 0) AS total_uses
        FROM recipes
        WHERE status = 'active'
        """
    ).fetchone()

    total_tokens = sum(r["prompt_tokens"] + r["output_tokens"] for r in rows)
    local_tokens = sum(
        r["prompt_tokens"] + r["output_tokens"]
        for r in rows
        if r["task_tier"] == "local" or r["tos_class"] == "open_permissive"
    )
    frontier_in = sum(
        r["prompt_tokens"]
        for r in rows
        if not (r["task_tier"] == "local" or r["tos_class"] == "open_permissive")
    )
    frontier_out = sum(
        r["output_tokens"]
        for r in rows
        if not (r["task_tier"] == "local" or r["tos_class"] == "open_permissive")
    )
    all_in = sum(r["prompt_tokens"] for r in rows)
    all_out = sum(r["output_tokens"] for r in rows)

    total_usd = round(sum(r["cost_usd"] for r in rows), 4)
    frontier_list_usd = round(list_price_equiv(frontier_in, frontier_out), 2)
    full_frontier_equiv_usd = round(list_price_equiv(all_in, all_out), 2)
    local_pct = (100.0 * local_tokens / total_tokens) if total_tokens else 0.0

    if args.json:
        print(
            json.dumps(
                {
                    "since_utc": since_iso,
                    "total_tokens": total_tokens,
                    "local_tokens": local_tokens,
                    "local_token_share_pct": round(local_pct, 2),
                    "total_metered_cost_usd": total_usd,
                    "frontier_tokens_list_price_equiv_usd": frontier_list_usd,
                    "all_tokens_frontier_list_price_equiv_usd": full_frontier_equiv_usd,
                    "recipe_cache": dict(recipe_stats) if recipe_stats else {},
                    "by_provider": [dict(r) for r in rows],
                },
                indent=2,
            )
        )
        return

    print(f"=== Execution, Cache & Unit-Economics Scorecard (since {since_iso}) ===")
    if not rows:
        print("  (no executions recorded in selected window)")
        return

    header = (
        f"{'PROVIDER':<20} {'MODEL':<25} {'TIER':<14} {'RUNS':>4} {'CACHED':>6} "
        f"{'PROMPT_TOK':>11} {'OUT_TOK':>8} {'SHARE':>6} {'METERED($)':>10} {'LIST_EQ($)':>10}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        toks = r["prompt_tokens"] + r["output_tokens"]
        share = (100.0 * toks / total_tokens) if total_tokens else 0.0
        eq = list_price_equiv(r["prompt_tokens"], r["output_tokens"])
        print(
            f"{r['provider_id']:<20} {r['model_name'][:25]:<25} {r['task_tier'][:14]:<14} "
            f"{r['runs']:>4} {r['cache_assisted_runs']:>6} {r['prompt_tokens']:>11,} {r['output_tokens']:>8,} "
            f"{share:>5.1f}% ${r['cost_usd']:>9.4f} ${eq:>9.2f}"
        )
    print("-" * len(header))
    print(
        f"Local $0 GPU Token Share : {local_pct:.1f}% ({local_tokens:,} / {total_tokens:,} tokens)\n"
        f"Recipe Cache Inventory   : {recipe_stats['total_active']} active recipes "
        f"({recipe_stats['verified_recipes']} verified, {recipe_stats['total_uses']} cumulative cache hits)\n"
        f"Actual Metered Spend     : ${total_usd:.4f} (Frontier-only list-price equiv: ${frontier_list_usd:.2f} | "
        f"100%-Frontier baseline equiv: ${full_frontier_equiv_usd:.2f} @ $3/$15 per 1M)"
    )


if __name__ == "__main__":
    main()
