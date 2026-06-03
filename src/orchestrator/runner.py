"""Główny runner — uruchamia wybrane scenariusze i zapisuje wyniki."""
from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path

from .scenarios.xss import T01_StoredXSS, T02_ReflectedXSS
from .scenarios.csrf import T03_CSRF_RouteHandler, T04_CSRF_ServerAction
from .scenarios.sqli import T05_SQLInjection
from .scenarios.access_control import T06_SSRF, T07_IDOR, T08_AdminBypass
from .scenarios.other import (
    T09_CachePoisoning,
    T10_SecurityHeaders,
    T11_BruteForce,
    T12_SCA,
    DAST_ZAP,
    SAST_Semgrep,
)
from .scenarios.perf import P01_WebVitals


SCENARIOS = {
    "T01": T01_StoredXSS,
    "T02": T02_ReflectedXSS,
    "T03": T03_CSRF_RouteHandler,
    "T04": T04_CSRF_ServerAction,
    "T05": T05_SQLInjection,
    "T06": T06_SSRF,
    "T07": T07_IDOR,
    "T08": T08_AdminBypass,
    "T09": T09_CachePoisoning,
    "T10": T10_SecurityHeaders,
    "T11": T11_BruteForce,
    "T12": T12_SCA,
    "DAST": DAST_ZAP,
    "SAST": SAST_Semgrep,
    "P01": P01_WebVitals,
}


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stdout,
    )


def main():
    parser = argparse.ArgumentParser(description="NextMarket security test orchestrator")
    parser.add_argument("--variant", required=True, choices=["baseline", "master", "hardened"])
    parser.add_argument("--target", default="http://app:3000")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--only", help="Uruchom tylko jeden scenariusz, np. T05")
    parser.add_argument("--skip", nargs="*", default=[], help="Pomiń scenariusze")
    parser.add_argument("--mode", choices=["auto", "manual", "both"], default="auto",
                        help="auto=automatyczny test | manual=tylko generuj skrypty bash | both=test + skrypty")
    args = parser.parse_args()

    setup_logging()
    log = logging.getLogger("runner")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Wybór scenariuszy
    if args.only:
        if args.only not in SCENARIOS:
            log.error(f"Nieznany scenariusz: {args.only}")
            sys.exit(1)
        ids_to_run = [args.only]
    else:
        ids_to_run = [k for k in SCENARIOS if k not in args.skip]

    log.info(f"╔══════════════════════════════════════════════════════╗")
    log.info(f"║  NextMarket Security Test Harness                    ║")
    log.info(f"║  Variant: {args.variant:<43}║")
    log.info(f"║  Target:  {args.target:<43}║")
    log.info(f"║  Mode:    {args.mode:<43}║")
    log.info(f"║  Tests:   {','.join(ids_to_run):<43}║")
    log.info(f"╚══════════════════════════════════════════════════════╝")

    results = []
    for test_id in ids_to_run:
        cls = SCENARIOS[test_id]
        scenario = cls(target_url=args.target, variant=args.variant)
        result = scenario.execute(mode=args.mode)
        path = result.save(output_dir)
        results.append(result.to_dict())
        log.info(f"   💾 zapisano: {path}")

        # W trybie "both" lub "manual" zapisz także skrypt bash
        if args.mode in ("both", "manual") and result.manual_commands:
            script_path = result.save_manual_script(output_dir)
            if script_path:
                log.info(f"   📜 skrypt: {script_path}")

    # Agregat summary.json
    t_results = [r for r in results if r["id"].startswith("T")]
    summary = {
        "variant": args.variant,
        "target": args.target,
        "mode": args.mode,
        "total_scenarios": len(results),
        "exploited": sum(1 for r in t_results if r["exploited"]),
        "by_severity": {
            sev: sum(1 for r in results if r.get("severity") == sev)
            for sev in ["critical", "high", "medium", "low", "none"]
        },
        "scenarios": [
            {
                "id": r["id"],
                "name": r["name"],
                "exploited": r["exploited"],
                "severity": r["severity"],
                "duration": r["duration_seconds"],
                "has_manual_commands": len(r.get("manual_commands", [])) > 0,
            }
            for r in results
        ],
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))

    log.info("")
    log.info(f"═══ PODSUMOWANIE [{args.variant}] ═══")
    log.info(f"Scenariuszy uruchomionych: {len(results)}")
    log.info(f"Podatnych (exploited): {summary['exploited']}/{len(t_results)}")
    log.info(f"Severity: {summary['by_severity']}")
    log.info(f"Pełny raport: {output_dir}/")


if __name__ == "__main__":
    main()
