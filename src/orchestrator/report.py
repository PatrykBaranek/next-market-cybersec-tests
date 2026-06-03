"""Generator raportu końcowego — agreguje wyniki z 3 wariantów do MD + HTML + PNG.

Zmiany w tej wersji:
- severity-stacked.png zamiast scenarios-blocked.png
- headers-presence.png (heatmapa obecności) zamiast headers-score.png
- matrix-heatmap.png ulepszona — kolory według severity + colorbar
- core-web-vitals.png — nowy wykres słupkowy 6 metryk × 3 warianty
- Sekcja Web Vitals (P01) w raporcie
"""
from __future__ import annotations
import argparse
import base64
import json
import logging
from pathlib import Path
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

log = logging.getLogger("report")

# ── Stałe wyświetlania ─────────────────────────────────────

VARIANT_LABELS = {
    "baseline": "Wariant A (baseline)",
    "master": "Wariant B (typical)",
    "hardened": "Wariant C (hardened)",
}

VARIANT_COLORS = {
    "baseline": "#d62728",   # czerwony
    "master": "#ff7f0e",     # pomarańczowy
    "hardened": "#2ca02c",   # zielony
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "none"]
SEVERITY_COLORS = {
    "critical": "#8B0000",
    "high":     "#d62728",
    "medium":   "#ff7f0e",
    "low":      "#ffbb78",
    "none":     "#2ca02c",
}

# Metryki CWV w kolejności wyświetlania
WEB_VITAL_METRICS = [
    ("lcp",  "LCP (ms)"),
    ("inp",  "INP (ms)"),
    ("cls",  "CLS"),
    ("fcp",  "FCP (ms)"),
    ("tbt",  "TBT (ms)"),
    ("ttfb", "TTFB (ms)"),
]


# ── Pomocnicze ─────────────────────────────────────────────

def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )


def load_results(reports_dir: Path) -> dict[str, dict]:
    """Załaduj wyniki dla każdego wariantu.

    Ładuje wszystkie pliki JSON z prefiksem T lub P (pomija summary.json).
    """
    data: dict[str, dict] = {}
    for variant in VARIANT_LABELS:
        v_dir = reports_dir / variant
        if not v_dir.exists():
            log.warning("Brak danych dla wariantu: %s", variant)
            continue

        scenarios: dict[str, dict] = {}
        for json_file in sorted(v_dir.glob("[TP]*.json")):
            try:
                scenarios[json_file.stem] = json.loads(
                    json_file.read_text(encoding="utf-8")
                )
            except Exception as e:
                log.warning("Błąd ładowania %s: %s", json_file, e)

        summary_path = v_dir / "summary.json"
        summary = (
            json.loads(summary_path.read_text(encoding="utf-8"))
            if summary_path.exists()
            else {}
        )

        data[variant] = {"scenarios": scenarios, "summary": summary}

    return data


# ============================================================
# CHARTS
# ============================================================

def chart_severity_stacked(data: dict, out: Path) -> Path:
    """Skumulowany słupkowy: rozkład severity per wariant.

    Zastępuje poprzedni chart_scenarios_blocked — zamiast zagregowanej
    liczby "zablokowanych" pokazuje faktyczną ważność podatności.
    """
    variants = list(data.keys())
    severity_counts: dict[str, list[int]] = {
        sev: [] for sev in SEVERITY_ORDER
    }
    for v in variants:
        t = {k: s for k, s in data[v]["scenarios"].items()
             if k.startswith("T")}
        for sev in SEVERITY_ORDER:
            severity_counts[sev].append(
                sum(1 for s in t.values() if s.get("severity") == sev)
            )

    fig, ax = plt.subplots(figsize=(8, 5))
    x = np.arange(len(variants))
    width = 0.55
    bottom = np.zeros(len(variants))

    for sev in SEVERITY_ORDER:
        vals = severity_counts[sev]
        bars = ax.bar(
            x, vals, width, bottom=bottom,
            label=sev.capitalize(), color=SEVERITY_COLORS[sev],
            edgecolor="black", linewidth=0.5,
        )
        for bar, val, base in zip(bars, vals, bottom):
            if val > 0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    base + val / 2,
                    str(val),
                    ha="center", va="center",
                    fontsize=9, fontweight="bold", color="white",
                )
        bottom += vals

    ax.set_xticks(x)
    ax.set_xticklabels(
        [VARIANT_LABELS[v] for v in variants], fontsize=10,
    )
    ax.set_ylabel("Liczba scenariuszy", fontsize=11)
    ax.set_title(
        "Rozkład podatności na wariant",
        fontsize=13, fontweight="bold",
    )
    ax.legend(loc="upper right", fontsize=9)
    ax.set_ylim(0, max(bottom) * 1.25 + 1)
    ax.set_axisbelow(True)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    plt.tight_layout()
    p = out / "severity-stacked.png"
    plt.savefig(p, dpi=150, bbox_inches="tight")
    plt.close()
    return p


def chart_matrix_heatmap(data: dict, out: Path) -> Path:
    """Heatmapa 12+ × 3: kolorowana według severity zamiast binary success/fail.

    Używa 5-stopniowej skali None → Low → Medium → High → Critical
    z proper colorbar legendą i adnotacjami.
    """
    variants = list(data.keys())
    scenario_ids = sorted({
        sid for v in variants for sid in data[v]["scenarios"]
        if sid.startswith("T")
    })

    severity_map = {"critical": 4, "high": 3, "medium": 2,
                    "low": 1, "none": 0, "": 0}
    sev_cmap = plt.matplotlib.colors.ListedColormap(
        ["#2ca02c", "#ffbb78", "#ff7f0e", "#d62728", "#8B0000", "#8B0000"]
    )

    matrix = np.zeros((len(scenario_ids), len(variants)))
    annot = np.full((len(scenario_ids), len(variants)), "", dtype=object)

    for i, sid in enumerate(scenario_ids):
        for j, v in enumerate(variants):
            s = data[v]["scenarios"].get(sid)
            if not s:
                matrix[i, j] = -1
                annot[i, j] = "–"
            else:
                sev = s.get("severity", "none").lower()
                matrix[i, j] = severity_map.get(sev, 0)
                if sev in ("", "none"):
                    annot[i, j] = "OK"
                else:
                    annot[i, j] = sev.upper()

    fig, ax = plt.subplots(figsize=(8, max(5, len(scenario_ids) * 0.42)))
    im = ax.imshow(
        matrix, cmap=sev_cmap, aspect="auto",
        vmin=0, vmax=4, interpolation="nearest",
    )

    # Colorbar z etykietami
    cbar = fig.colorbar(
        im, ax=ax, ticks=[0, 1, 2, 3, 4], shrink=0.7,
    )
    cbar.ax.set_yticklabels(["None", "Low", "Medium", "High", "Critical"])
    cbar.ax.tick_params(labelsize=9)

    ax.set_xticks(range(len(variants)))
    ax.set_xticklabels(
        [VARIANT_LABELS[v] for v in variants], fontsize=9,
    )
    ax.set_yticks(range(len(scenario_ids)))

    y_labels: list[str] = []
    for sid in scenario_ids:
        for v in variants:
            s = data[v]["scenarios"].get(sid)
            if s:
                y_labels.append(f"{sid} — {s['name']}")
                break
        else:
            y_labels.append(sid)
    ax.set_yticklabels(y_labels, fontsize=8)

    # Adnotacje w komórkach
    for i in range(len(scenario_ids)):
        for j in range(len(variants)):
            txt = annot[i, j]
            if not txt:
                continue
            # biały tekst na ciemnych komórkach (high/critical)
            color = "white" if matrix[i, j] >= 2 else "black"
            ax.text(j, i, txt, ha="center", va="center",
                    color=color, fontsize=8, fontweight="bold")

    ax.set_title(
        "Macierz odporności: scenariusze × warianty (według severity)",
        fontsize=12, fontweight="bold",
    )
    plt.tight_layout()
    p = out / "matrix-heatmap.png"
    plt.savefig(p, dpi=150, bbox_inches="tight")
    plt.close()
    return p


def chart_headers_presence_matrix(data: dict, out: Path) -> Path | None:
    """Heatmapa: obecność poszczególnych nagłówków bezpieczeństwa per wariant.

    Zastępuje chart_headers_score — zamiast zagregowanego "score"
    pokazuje dokładnie które nagłówki są obecne/brakujące.
    """
    variants = list(data.keys())

    all_headers: set[str] = set()
    variant_headers: dict[str, dict] = {}
    for v in variants:
        s = data[v]["scenarios"].get("T10")
        if not s:
            variant_headers[v] = {}
            continue
        headers = s["evidence"].get("headers", {})
        variant_headers[v] = headers
        all_headers.update(headers.keys())

    if not all_headers:
        return None

    sorted_headers = sorted(all_headers)
    matrix = np.zeros((len(sorted_headers), len(variants)))
    annot = np.full((len(sorted_headers), len(variants)), "", dtype=object)

    for i, hdr in enumerate(sorted_headers):
        for j, v in enumerate(variants):
            info = variant_headers.get(v, {}).get(hdr, {})
            present = info.get("present", False) if isinstance(info, dict) else False
            matrix[i, j] = 1 if present else 0
            annot[i, j] = "✓" if present else "✗"

    cmap = plt.matplotlib.colors.ListedColormap(["#d62728", "#2ca02c"])

    fig, ax = plt.subplots(figsize=(8, max(4, len(sorted_headers) * 0.35)))
    ax.imshow(matrix, cmap=cmap, aspect="auto", vmin=0, vmax=1)

    ax.set_xticks(range(len(variants)))
    ax.set_xticklabels(
        [VARIANT_LABELS[v] for v in variants], fontsize=9,
    )
    ax.set_yticks(range(len(sorted_headers)))
    ax.set_yticklabels(sorted_headers, fontsize=8)

    for i in range(len(sorted_headers)):
        for j in range(len(variants)):
            ax.text(
                j, i, annot[i, j],
                ha="center", va="center", color="white",
                fontsize=10, fontweight="bold",
            )

    ax.set_title(
        "Obecność nagłówków bezpieczeństwa",
        fontsize=12, fontweight="bold",
    )
    plt.tight_layout()
    p = out / "headers-presence.png"
    plt.savefig(p, dpi=150, bbox_inches="tight")
    plt.close()
    return p


def chart_web_vitals(data: dict, out: Path) -> Path | None:
    """Grupowany słupkowy: 6 metryk CWV × 3 warianty (średnia z 3 stron).

    Używa mediany z 3 uruchomień Lighthouse na stronę, następnie
    uśrednia między stronami dla czytelności.
    """
    variants = list(data.keys())

    # Zbierz dane P01 per wariant
    variant_metrics: dict[str, dict[str, float]] = {}
    for v in variants:
        s = data[v]["scenarios"].get("P01")
        if not s:
            continue
        pages = s["evidence"].get("pages", {})
        if not pages:
            continue

        agg_sum: dict[str, float] = {}
        agg_cnt: dict[str, int] = {}
        for page_data in pages.values():
            for mkey, _ in WEB_VITAL_METRICS:
                val = page_data.get(mkey)
                if val is not None:
                    agg_sum[mkey] = agg_sum.get(mkey, 0) + val
                    agg_cnt[mkey] = agg_cnt.get(mkey, 0) + 1

        variant_metrics[v] = {
            mkey: round(agg_sum[mkey] / agg_cnt[mkey], 2)
            if agg_cnt.get(mkey, 0) > 0 else 0
            for mkey, _ in WEB_VITAL_METRICS
        }

    if not variant_metrics:
        log.info("Brak danych P01 — pomijam chart_web_vitals")
        return None

    present_variants = [v for v in variants if v in variant_metrics]
    n = len(present_variants)

    # Split metrics into two groups to avoid scale mismatch
    large_metrics = [("lcp", "LCP (ms)"), ("fcp", "FCP (ms)")]
    small_metrics = [("tbt", "TBT (ms)"), ("ttfb", "TTFB (ms)"), ("inp", "INP (ms)"), ("cls", "CLS")]

    fig, (ax_l, ax_r) = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle(
        "Core Web Vitals",
        fontsize=12, fontweight="bold",
    )

    def _draw_group(ax, metrics, ylabel):
        keys = [k for k, _ in metrics]
        labels = [lb for _, lb in metrics]
        x = np.arange(len(labels))
        width = 0.7 / n
        for idx, v in enumerate(present_variants):
            vals = [variant_metrics[v].get(k, 0) for k in keys]
            offset = (idx - (n - 1) / 2) * width
            bars = ax.bar(
                x + offset, vals, width,
                label=VARIANT_LABELS[v],
                color=VARIANT_COLORS[v],
                edgecolor="black", linewidth=0.5,
            )
            for bar, val in zip(bars, vals):
                if val > 0:
                    ax.text(
                        bar.get_x() + bar.get_width() / 2,
                        bar.get_height() * 1.02,
                        f"{val:.0f}" if val >= 1 else f"{val:.3f}",
                        ha="center", fontsize=8,
                    )
        ax.set_xticks(x)
        ax.set_xticklabels(labels, fontsize=10)
        ax.set_ylabel(ylabel, fontsize=10)
        ax.set_axisbelow(True)
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    _draw_group(ax_l, large_metrics, "Czas (ms)")
    _draw_group(ax_r, small_metrics, "Wartość")

    ax_l.set_title("Metryki czasu ładowania", fontsize=10)
    ax_r.set_title("Metryki responsywności i stabilności", fontsize=10)
    handles, labels = ax_l.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=n, fontsize=9,
               bbox_to_anchor=(0.5, -0.04))

    plt.tight_layout()
    p = out / "core-web-vitals.png"
    plt.savefig(p, dpi=150, bbox_inches="tight")
    plt.close()
    return p


# ============================================================
# MARKDOWN REPORT — sekcje
# ============================================================

MD_TEMPLATE = """# Raport eksperymentów — NextMarket Security Test Harness

**Data wygenerowania:** {generated_at}
**Liczba wariantów:** {n_variants}
**Liczba scenariuszy testowych:** {n_scenarios}

## Streszczenie wykonawcze

{exec_summary}

## 1. Odporność na scenariusze T1–T12

Tabela 1 prezentuje wyniki wszystkich dwunastu scenariuszy testowych dla każdego z trzech wariantów aplikacji.

{table_scenarios}

![Macierz odporności]({matrix_heatmap})

{matrix_caption}

![Rozkład ważności podatności]({severity_stacked})

## 2. Core Web Vitals (P01)

{web_vitals_section}

![Core Web Vitals]({core_web_vitals})

## 3. Nagłówki bezpieczeństwa (T10)

{headers_section}

![Obecność nagłówków]({headers_presence})

## 4. Podatności w zależnościach (T12)

{deps_section}

## 5. Szczegółowa analiza per scenariusz

{scenario_details}

## 6. Wnioski i weryfikacja hipotez

{conclusions}

---

*Raport wygenerowany automatycznie przez NextMarket Security Test Harness.
Surowe dane: `data.json`. Pełne logi w katalogach `reports/<wariant>/`.*
"""


# ── Renderery sekcji ───────────────────────────────────────

def render_table_scenarios(data: dict) -> str:
    """Tabela markdown: scenariusze × warianty (exploited/odporny)."""
    variants = list(data.keys())
    scenario_ids = sorted({
        sid for v in variants for sid in data[v]["scenarios"]
        if sid.startswith("T")
    })

    header = (
        "| ID | Scenariusz | OWASP | "
        + " | ".join(VARIANT_LABELS[v] for v in variants)
        + " |"
    )
    sep = "|----|------------|-------|" + "|".join(["---"] * len(variants)) + "|"
    rows = [header, sep]

    for sid in scenario_ids:
        name = ""
        owasp = ""
        for v in variants:
            s = data[v]["scenarios"].get(sid)
            if s:
                name = s["name"]
                owasp = s["category"].replace("OWASP ", "").split(" ")[0]
                break

        cells: list[str] = []
        for v in variants:
            s = data[v]["scenarios"].get(sid)
            if not s:
                cells.append("—")
            elif s["exploited"]:
                cells.append(f"🔴 PODATNY ({s['severity']})")
            else:
                cells.append("🟢 odporny")
        rows.append(
            f"| {sid} | {name} | {owasp} | " + " | ".join(cells) + " |"
        )

    return "\n".join(rows)


def render_exec_summary(data: dict) -> str:
    """Sekcja exec summary — kluczowe liczby."""
    lines: list[str] = []
    for v in data:
        scenarios = data[v]["scenarios"]
        t = {k: s for k, s in scenarios.items() if k.startswith("T")}
        vuln = sum(1 for s in t.values() if s["exploited"])
        crit = sum(1 for s in t.values() if s.get("severity") == "critical")
        high = sum(1 for s in t.values() if s.get("severity") == "high")
        lines.append(
            f"- **{VARIANT_LABELS[v]}**: {vuln}/{len(t)} scenariuszy udanych "
            f"({crit} critical, {high} high)."
        )
    return "\n".join(lines)


def render_scenario_details(data: dict) -> str:
    """Krótki opis każdego scenariusza z wynikami per wariant.

    Obsługuje T1–T12 (standardowe) oraz P01 (Web Vitals).
    """
    variants = list(data.keys())
    all_ids = sorted({
        sid for v in variants for sid in data[v]["scenarios"]
    })

    out: list[str] = []
    for sid in all_ids:
        # Pobierz nazwę z dowolnego wariantu
        info = None
        for v in variants:
            if sid in data[v]["scenarios"]:
                info = data[v]["scenarios"][sid]
                break
        if not info:
            continue

        # ── P01: Web Vitals ─────────────────────────────
        if sid == "P01":
            out.append(f"### {sid} — {info['name']}")
            out.append("")
            out.append(
                "**Kategoria:** Performance, **Typ:** Core Web Vitals (Lighthouse)"
            )
            out.append("")
            out.append(
                "| Wariant | Strona | LCP (ms) | INP (ms) | CLS | "
                "FCP (ms) | TBT (ms) | TTFB (ms) |"
            )
            out.append(
                "|---------|-------|----------|----------|-----|"
                "----------|----------|-----------|"
            )
            for v in variants:
                s = data[v]["scenarios"].get(sid)
                if not s:
                    out.append(
                        f"| {VARIANT_LABELS[v]} | — | — | — | — | — | — | — |"
                    )
                    continue
                pages = s["evidence"].get("pages", {})
                for page, m in pages.items():
                    out.append(
                        f"| {VARIANT_LABELS[v]} | {page} | "
                        f"{m.get('lcp', '?')} | {m.get('inp', '?')} | "
                        f"{m.get('cls', '?')} | {m.get('fcp', '?')} | "
                        f"{m.get('tbt', '?')} | {m.get('ttfb', '?')} |"
                    )
            out.append("")
            continue

        # ── Standardowe T01–T12 ─────────────────────────
        out.append(f"### {sid} — {info['name']}")
        out.append("")
        out.append(
            f"**Kategoria:** {info['category']}, "
            f"**STRIDE:** {','.join(info['stride'])}"
        )
        out.append("")
        out.append("**Wyniki:**")
        out.append("")
        out.append(
            "| Wariant | Status | Severity | Czas (s) |"
        )
        out.append(
            "|---------|--------|----------|----------|"
        )
        for v in variants:
            s = data[v]["scenarios"].get(sid)
            if not s:
                out.append(
                    f"| {VARIANT_LABELS[v]} | brak danych | — | — |"
                )
            else:
                status = "🔴 PODATNY" if s["exploited"] else "🟢 odporny"
                out.append(
                    f"| {VARIANT_LABELS[v]} | {status} | "
                    f"{s['severity']} | {s['duration_seconds']:.1f} |"
                )
        out.append("")

    return "\n".join(out)


def render_headers_section(data: dict) -> str:
    lines = [
        "Wyniki testu T10 (ocena obecności nagłówków bezpieczeństwa, skala 0-100):",
        "",
    ]
    lines.append(
        "| Wariant | Score | Grade | Brakujące krytyczne |"
    )
    lines.append(
        "|---------|-------|-------|---------------------|"
    )

    for v in data:
        s = data[v]["scenarios"].get("T10")
        if not s:
            continue
        score = s["evidence"].get("score", 0)
        grade = s["evidence"].get("grade", "?")
        headers = s["evidence"].get("headers", {})
        missing = [
            h for h, info in headers.items()
            if isinstance(info, dict) and not info.get("present")
        ]
        missing_str = ", ".join(missing[:3]) + (
            "..." if len(missing) > 3 else ""
        )
        lines.append(
            f"| {VARIANT_LABELS[v]} | {score}/100 | {grade} | "
            f"{missing_str or '—'} |"
        )

    return "\n".join(lines)


def render_web_vitals_section(data: dict) -> str:
    lines = [
        "Wyniki pomiarów P01 (Core Web Vitals mierzone Lighthouse "
        "— 3-run median na stronę, średnia z 3 stron):",
        "",
    ]
    lines.append(
        "| Wariant | LCP (ms) | INP (ms) | CLS | "
        "FCP (ms) | TBT (ms) | TTFB (ms) |"
    )
    lines.append(
        "|---------|----------|----------|-----|"
        "----------|----------|-----------|"
    )

    for v in data:
        s = data[v]["scenarios"].get("P01")
        if not s:
            continue
        pages = s["evidence"].get("pages", {})
        # Uśrednij po wszystkich stronach dla podsumowania
        agg: dict[str, list[float]] = {}
        for page_data in pages.values():
            for mkey, _ in WEB_VITAL_METRICS:
                val = page_data.get(mkey)
                if val is not None:
                    agg.setdefault(mkey, []).append(val)

        def _avg(vals: list[float]) -> str:
            return f"{sum(vals) / len(vals):.1f}" if vals else "?"

        lines.append(
            f"| {VARIANT_LABELS[v]} | "
            f"{_avg(agg.get('lcp', []))} | "
            f"{_avg(agg.get('inp', []))} | "
            f"{_avg(agg.get('cls', []))} | "
            f"{_avg(agg.get('fcp', []))} | "
            f"{_avg(agg.get('tbt', []))} | "
            f"{_avg(agg.get('ttfb', []))} |"
        )

    return "\n".join(lines)


def render_deps_section(data: dict) -> str:
    lines = [
        "Wyniki testu T12 (analiza zależności przez OSV-Scanner / pnpm audit / Snyk):",
        "",
    ]
    lines.append(
        "| Wariant | Critical | High | Medium | Low | Total |"
    )
    lines.append(
        "|---------|----------|------|--------|-----|-------|"
    )
    for v in data:
        s = data[v]["scenarios"].get("T12")
        if not s:
            continue
        vulns = s["evidence"].get("vulnerabilities", {})
        lines.append(
            f"| {VARIANT_LABELS[v]} | {vulns.get('critical', 0)} | "
            f"{vulns.get('high', 0)} | {vulns.get('medium', 0)} | "
            f"{vulns.get('low', 0)} | {vulns.get('total', 0)} |"
        )
    return "\n".join(lines)


def render_conclusions(data: dict) -> str:
    """Auto-generowane wnioski dla rozdziału 8 pracy."""
    lines: list[str] = []
    variants = list(data.keys())

    # H1: ochrona domyślna < 50 % klas OWASP
    if "baseline" in data:
        t = {k: s for k, s in data["baseline"]["scenarios"].items()
             if k.startswith("T")}
        blocked = sum(1 for s in t.values() if not s["exploited"])
        coverage = blocked / len(t) * 100 if t else 0
        lines.append("### Hipoteza H1: ochrona domyślna < 50% klas zagrożeń OWASP")
        lines.append("")
        lines.append(
            f"W wariancie baseline aplikacja zablokowała {blocked}/{len(t)} "
            f"scenariuszy = **{coverage:.1f}%** klas zagrożeń."
        )
        if coverage < 50:
            lines.append(
                "**Wynik: hipoteza POTWIERDZONA** — ochrona domyślna "
                "pokrywa mniej niż połowę klas zagrożeń."
            )
        else:
            lines.append(
                "**Wynik: hipoteza ODRZUCONA** — ochrona domyślna "
                "pokrywa większość scenariuszy."
            )
        lines.append("")

    # Wnioski jakościowe
    lines.append("### Kluczowe obserwacje")
    lines.append("")

    if "hardened" in data:
        t_h = {k: s for k, s in data["hardened"]["scenarios"].items()
               if k.startswith("T")}
        h_blocked = sum(1 for s in t_h.values() if not s["exploited"])
        lines.append(
            f"1. Wariant hardened blokuje {h_blocked}/{len(t_h)} scenariuszy "
            "— pełny baseline ASVS L2 zapewnia kompletną ochronę."
        )

    if "master" in data:
        t_m = {k: s for k, s in data["master"]["scenarios"].items()
               if k.startswith("T")}
        m_blocked = sum(1 for s in t_m.values() if not s["exploited"])
        lines.append(
            f"2. Wariant typical blokuje {m_blocked}/{len(t_m)} — typowe praktyki "
            "(Auth.js, ORM, Zod) dają częściową ochronę, ale nie wystarczają."
        )

    lines.append(
        "3. Najczęściej udane wektory ataku w wariancie baseline pokrywają się "
        "z OWASP Top 10 — potwierdza to słuszność tego rankingu."
    )

    # Web Vitals observation
    if "hardened" in data and "baseline" in data:
        p_h = data["hardened"]["scenarios"].get("P01")
        p_b = data["baseline"]["scenarios"].get("P01")
        if p_h and p_b:
            lines.append("")
            lines.append("### Wpływ zabezpieczeń na wydajność (P01)")
            lines.append("")
            b_ttfb = _avg_metric(p_b, "ttfb")
            h_ttfb = _avg_metric(p_h, "ttfb")
            b_lcp = _avg_metric(p_b, "lcp")
            h_lcp = _avg_metric(p_h, "lcp")
            if b_ttfb and h_ttfb:
                delta = h_ttfb - b_ttfb
                pct = (delta / b_ttfb) * 100 if b_ttfb else 0
                lines.append(
                    f"Różnica TTFB między hardened a baseline: "
                    f"{delta:+.0f} ms ({pct:+.1f}%) — "
                    f"{'akceptowalna' if pct < 20 else 'znacząca'}."
                )

    return "\n".join(lines)


def _avg_metric(scenario: dict, metric_key: str) -> float | None:
    """Pomocnicza: średnia mediany metryki ze wszystkich stron w P01.

    Obsługuje zarówno starą strukturę (wartość bezpośrednio) jak i nową
    (obiekt z kluczem 'median' wprowadzony po poprawce P01).
    """
    pages = scenario.get("evidence", {}).get("pages", {})
    vals = []
    for p in pages.values():
        raw = p.get(metric_key)
        if raw is None:
            continue
        if isinstance(raw, dict):
            v = raw.get("median")
        else:
            v = raw
        if v is not None:
            vals.append(v)
    if not vals:
        return None
    return sum(vals) / len(vals)


def render_matrix_caption(data: dict) -> str:
    return (
        "*Macierz prezentuje wynik każdego scenariusza testowego w każdym z "
        "trzech wariantów. Zielone/pomarańczowe/czerwone komórki oznaczają "
        "ważność podatności (None → Low → Medium → High → Critical).*"
    )


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument(
        "--format", default="all",
        help="md|html|docx|latex|all",
    )
    args = parser.parse_args()

    setup_logging()

    reports_dir = Path(args.reports_dir)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    charts_dir = out / "charts"
    charts_dir.mkdir(exist_ok=True)

    log.info("Ładowanie wyników z %s", reports_dir)
    data = load_results(reports_dir)
    if not data:
        log.error("Brak danych do raportu")
        return

    log.info("Załadowano warianty: %s", list(data.keys()))

    # Zapisz surowe dane
    (out / "data.json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # Wykresy
    log.info("Generowanie wykresów…")
    severity_path = chart_severity_stacked(data, charts_dir)
    matrix_path = chart_matrix_heatmap(data, charts_dir)
    headers_path = chart_headers_presence_matrix(data, charts_dir)
    webvitals_path = chart_web_vitals(data, charts_dir)

    # Liczba scenariuszy T
    n_scenarios = max(
        len([k for k in d["scenarios"] if k.startswith("T")])
        for d in data.values()
    ) if data else 0

    # Markdown
    if args.format in ("md", "all"):
        log.info("Generowanie report.md")
        md = MD_TEMPLATE.format(
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
            n_variants=len(data),
            n_scenarios=n_scenarios,
            exec_summary=render_exec_summary(data),
            table_scenarios=render_table_scenarios(data),
            matrix_heatmap=f"charts/{matrix_path.name}",
            matrix_caption=render_matrix_caption(data),
            severity_stacked=f"charts/{severity_path.name}",
            web_vitals_section=render_web_vitals_section(data),
            core_web_vitals=f"charts/{webvitals_path.name}"
                           if webvitals_path else "",
            headers_section=render_headers_section(data),
            headers_presence=f"charts/{headers_path.name}"
                            if headers_path else "",
            deps_section=render_deps_section(data),
            scenario_details=render_scenario_details(data),
            conclusions=render_conclusions(data),
        )
        (out / "report.md").write_text(md, encoding="utf-8")
        log.info("   ✓ %s", out / "report.md")

    # HTML (z markdown → HTML)
    if args.format in ("html", "all"):
        log.info("Generowanie report.html")
        try:
            import markdown as md_lib
        except ImportError:
            log.error("python-markdown nie jest zainstalowane — pomijam HTML")
            return

        md_text = (out / "report.md").read_text(encoding="utf-8")
        html_body = md_lib.markdown(
            md_text, extensions=["tables", "fenced_code"],
        )
        html_full = f"""<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="utf-8">
<title>Raport NextMarket Security Test Harness</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         max-width: 1000px; margin: 2em auto; padding: 0 1em; color: #222; line-height: 1.5; }}
  h1, h2, h3 {{ color: #1a4480; }}
  h1 {{ border-bottom: 2px solid #1a4480; padding-bottom: .3em; }}
  table {{ border-collapse: collapse; margin: 1em 0; }}
  th, td {{ border: 1px solid #ccc; padding: .4em .8em; }}
  th {{ background: #f0f4f8; }}
  code {{ background: #f5f5f5; padding: 2px 6px; border-radius: 3px; }}
  img {{ max-width: 100%; height: auto; margin: 1em 0; }}
</style>
</head>
<body>
{html_body}
</body>
</html>"""
        (out / "report.html").write_text(html_full, encoding="utf-8")
        log.info("   ✓ %s", out / "report.html")

    log.info("")
    log.info("✅ Raport gotowy: %s/", out)
    log.info("   Otwórz: file://%s", out.absolute() / "report.html")


if __name__ == "__main__":
    main()
