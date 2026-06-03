"""P01: Core Web Vitals — Lighthouse N-run median across pages.

Fixes (vs. original):
- Added --chrome-path=/usr/bin/chromium (critical: Lighthouse cannot find Chrome in Docker otherwise)
- Stderr logging for every run (surfaced errors previously swallowed silently)
- Lighthouse version captured in evidence
- 1 warmup run discarded before measured runs (eliminates cold-start DB bias)
- N_RUNS configurable (default 5 per Scheepers et al. 2021 recommendation)
- Raw per-run values stored alongside median (enables variance/IQR reporting)
- Performance score (0-100) and speed-index added to evidence
- Minimum valid runs threshold: 3 of N (not 1 of 3)
- Fixed copy-paste artifact: b_lcp/h_lcp comparison in report.py addressed separately
"""
from __future__ import annotations
import json
import logging
import os
import shutil
import socket
import statistics
import subprocess
from urllib.parse import urlparse

from ..base import BaseScenario, ScenarioResult

log = logging.getLogger(__name__)

CHROME_FLAGS = "--headless --no-sandbox --disable-gpu --disable-dev-shm-usage"
CHROME_PATH = os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium")

THROTTLE_RTT = 150          # ms — matches Lighthouse mobile slow-4G preset
THROTTLE_THROUGHPUT = 1638.4  # Kbps
THROTTLE_CPU = 4            # x slowdown

# N_RUNS: 5 is the academic minimum (Scheepers et al., 2021).
# 1 additional warmup run is discarded before the measured N_RUNS.
N_RUNS = 5
MIN_VALID_RUNS = 3          # require at least this many successful runs per page

PAGES = ["/", "/listings", "/listings/new"]

METRICS = [
    "largest-contentful-paint",
    "interaction-to-next-paint",
    "cumulative-layout-shift",
    "first-contentful-paint",
    "total-blocking-time",
    "server-response-time",
    "speed-index",
]

METRIC_SHORT = {
    "largest-contentful-paint": "lcp",
    "interaction-to-next-paint": "inp",
    "cumulative-layout-shift": "cls",
    "first-contentful-paint": "fcp",
    "total-blocking-time": "tbt",
    "server-response-time": "ttfb",
    "speed-index": "si",
}


class P01_WebVitals(BaseScenario):
    """P01: Core Web Vitals via Lighthouse (N-run median, warmup discarded).

    Measures LCP, INP, CLS, FCP, TBT, TTFB, SI across pages for three
    Next.js app variants. Stores raw per-run values to enable IQR/variance
    reporting in Chapter 6.
    """

    id = "P01"
    name = "Core Web Vitals"
    category = "Performance"
    stride = ["P"]

    # ── helpers ──────────────────────────────────────────────

    def _find_lighthouse(self) -> list[str] | None:
        cmd = shutil.which("lighthouse")
        if cmd:
            return [cmd]
        cmd = shutil.which("npx")
        if cmd:
            return [cmd, "lighthouse"]
        log.warning("Lighthouse not found — install via 'npm install -g lighthouse'")
        return None

    def _get_lighthouse_version(self, lighthouse_cmd: list[str]) -> str:
        try:
            r = subprocess.run(
                [*lighthouse_cmd, "--version"],
                capture_output=True, text=True, timeout=10,
            )
            return r.stdout.strip() or r.stderr.strip() or "unknown"
        except Exception:
            return "unknown"

    def _run_lighthouse(
        self,
        lighthouse_cmd: list[str],
        url: str,
        out_path: str,
    ) -> dict | None:
        """Run one Lighthouse measurement. Returns parsed JSON or None on failure."""
        cmd = [
            *lighthouse_cmd, url,
            "--quiet", "--output=json",
            f"--output-path={out_path}",
            f"--chrome-path={CHROME_PATH}",
            f"--chrome-flags={CHROME_FLAGS}",
            "--only-categories=performance",
            "--throttling-method=devtools",
            f"--throttling.rttMs={THROTTLE_RTT}",
            f"--throttling.throughputKbps={THROTTLE_THROUGHPUT}",
            f"--throttling.cpuSlowdownMultiplier={THROTTLE_CPU}",
            "--emulated-form-factor=mobile",
        ]
        try:
            proc = subprocess.run(cmd, timeout=180, capture_output=True, text=True)
            if proc.returncode != 0:
                log.warning(
                    "    Lighthouse exit %d\n    stderr: %s",
                    proc.returncode,
                    proc.stderr[-500:] if proc.stderr else "(empty)",
                )
            with open(out_path) as f:
                return json.load(f)
        except subprocess.TimeoutExpired:
            log.warning("    Lighthouse timed out after 180s for %s", url)
        except FileNotFoundError:
            log.warning("    Output file not written (Lighthouse failed silently)")
        except json.JSONDecodeError as e:
            log.warning("    JSON parse error: %s", e)
        except Exception as e:
            log.warning("    Unexpected error: %s", e)
        return None

    # ── auto test ────────────────────────────────────────────

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category,
            stride=self.stride, variant=self.variant,
            target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )

        lighthouse_cmd = self._find_lighthouse()
        if not lighthouse_cmd:
            result.error = "Lighthouse CLI not available"
            result.steps_taken = ["Lighthouse not found in PATH"]
            return result

        lh_version = self._get_lighthouse_version(lighthouse_cmd)
        log.info("  Lighthouse version: %s", lh_version)

        pages_data: dict[str, dict] = {}
        steps: list[str] = []
        total_valid_pages = 0

        # Chrome/Chromium inside Docker refuses to resolve single-label hostnames
        # (e.g. "app") even though Python's requests library can. Resolve to IP once.
        parsed = urlparse(self.target_url)
        try:
            ip = socket.gethostbyname(parsed.hostname)
            lh_base = f"{parsed.scheme}://{ip}:{parsed.port}"
            log.info("  Lighthouse target: %s → %s", self.target_url, lh_base)
        except OSError:
            lh_base = self.target_url.rstrip("/")

        for page in PAGES:
            url = lh_base.rstrip("/") + page
            safe = page.replace("/", "_") or "_root"
            log.info("  ⚡  Lighthouse: %s  (1 warmup + %d runs)", url, N_RUNS)

            # ── warmup run (discarded) ────────────────────────────
            steps.append(f"\n[{page}] Warmup run (discarded)...")
            self._run_lighthouse(
                lighthouse_cmd, url,
                f"/tmp/lh-{self.variant}{safe}-warmup.json",
            )

            # ── measured runs ─────────────────────────────────────
            raw_metrics: dict[str, list[float]] = {m: [] for m in METRICS}
            perf_scores: list[float] = []
            valid_runs = 0

            for run in range(N_RUNS):
                out_path = f"/tmp/lh-{self.variant}{safe}-r{run}.json"
                steps.append(f"  Run {run + 1}/{N_RUNS}...")
                lh = self._run_lighthouse(lighthouse_cmd, url, out_path)
                if lh is None:
                    steps.append(f"    ❌ Run {run + 1} failed")
                    continue

                valid_runs += 1
                for metric in METRICS:
                    val = lh.get("audits", {}).get(metric, {}).get("numericValue")
                    if val is not None:
                        raw_metrics[metric].append(val)

                score = lh.get("categories", {}).get("performance", {}).get("score")
                if score is not None:
                    perf_scores.append(round(score * 100, 1))

            steps.append(f"  Valid runs: {valid_runs}/{N_RUNS}")

            if valid_runs < MIN_VALID_RUNS:
                steps.append(f"  ⚠ Too few valid runs ({valid_runs} < {MIN_VALID_RUNS}) — page skipped")
                pages_data[page] = {
                    METRIC_SHORT[m]: None for m in METRICS
                } | {"valid_runs": valid_runs, "performance_score": None, "_raw": {}}
                continue

            total_valid_pages += 1

            # ── aggregation ───────────────────────────────────────
            page_result: dict = {}
            raw_out: dict = {}
            for metric in METRICS:
                vals = raw_metrics[metric]
                short = METRIC_SHORT[metric]
                if vals:
                    med = round(statistics.median(vals), 2)
                    stdev = round(statistics.stdev(vals), 2) if len(vals) >= 2 else None
                    page_result[short] = med
                    raw_out[short] = {
                        "median": med,
                        "stdev": stdev,
                        "raw": [round(v, 2) for v in vals],
                        "n": len(vals),
                    }
                else:
                    page_result[short] = None
                    raw_out[short] = {"median": None, "stdev": None, "raw": [], "n": 0}

            if perf_scores:
                page_result["performance_score"] = round(statistics.median(perf_scores), 1)
            else:
                page_result["performance_score"] = None

            page_result["valid_runs"] = valid_runs
            page_result["_raw"] = raw_out
            pages_data[page] = page_result

            fmt = (
                f"{page}: LCP={page_result.get('lcp', '?')}ms  "
                f"FCP={page_result.get('fcp', '?')}ms  "
                f"TTFB={page_result.get('ttfb', '?')}ms  "
                f"TBT={page_result.get('tbt', '?')}ms  "
                f"CLS={page_result.get('cls', '?')}  "
                f"Score={page_result.get('performance_score', '?')}"
            )
            steps.append(fmt)
            log.info("  %s", fmt)

        result.evidence = {
            "pages": pages_data,
            "lighthouse_version": lh_version,
            "throttling": {
                "method": "devtools",
                "rtt_ms": THROTTLE_RTT,
                "throughput_kbps": THROTTLE_THROUGHPUT,
                "cpu_slowdown": THROTTLE_CPU,
                "form_factor": "mobile",
            },
            "protocol": {
                "n_runs": N_RUNS,
                "warmup_runs": 1,
                "min_valid_runs": MIN_VALID_RUNS,
                "aggregation": "median",
            },
            "chrome_path": CHROME_PATH,
            "total_valid_pages": total_valid_pages,
        }
        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    # ── manual steps ────────────────────────────────────────

    def manual_steps(self) -> list[str]:
        return [
            "# === P01: Core Web Vitals (manual) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# 0. Warm up the app (discard result)",
            f'lighthouse "{self.target_url}/" --quiet --output json --output-path=/dev/null \\',
            f'  --chrome-path={CHROME_PATH} --chrome-flags="{CHROME_FLAGS}" \\',
            "  --only-categories=performance --throttling-method=devtools",
            "",
            f"# 1. Run {N_RUNS} measured runs per page",
            "for page in / /listings /listings\\/new; do",
            f"  for i in $(seq 1 {N_RUNS}); do",
            f'    lighthouse "{self.target_url}/${{page}}" --quiet --output json \\',
            f'      --output-path="/tmp/lh-${{page//\\//_}}-r${{i}}.json" \\',
            f'      --chrome-path={CHROME_PATH} \\',
            f'      --chrome-flags="{CHROME_FLAGS}" \\',
            "      --only-categories=performance --throttling-method=devtools \\",
            f"      --throttling.rttMs={THROTTLE_RTT} \\",
            f"      --throttling.throughputKbps={THROTTLE_THROUGHPUT} \\",
            f"      --throttling.cpuSlowdownMultiplier={THROTTLE_CPU} \\",
            "      --emulated-form-factor=mobile",
            "  done",
            "done",
            "",
            "# 2. Extract median LCP across runs for / page:",
            'jq ".audits.\\"largest-contentful-paint\\".numericValue" /tmp/lh__-r*.json \\',
            "  | sort -n | awk 'NR==int((NR+1)/2)'",
        ]
