# NextMarket Security Test Harness

Zautomatyzowany orchestrator testów bezpieczeństwa i wydajnościowych dla aplikacji NextMarket. Uruchamia 13 scenariuszy ataków (T1–T13), skanowanie ZAP DAST oraz pomiary Core Web Vitals (P01) dla trzech wariantów aplikacji (baseline / typical / hardened) w izolowanym środowisku Docker.

## Cel

Wygenerowanie **reprodukowalnych** wyników do rozdziału 8 pracy magisterskiej — z tabelami, wykresami i pełnym audit logiem.

## Wymagania

- Docker + Docker Compose
- Python 3.11+ (skrypty agregujące)
- ~8 GB wolnego RAM (równolegle: aplikacja + ZAP + DB + skanery)
- ~30 GB miejsca na dysku (raporty + obrazy Docker)
- Czas: **~45 minut na pełny przebieg per wariant** (3 warianty = ~2,5 h)

## Szybki start

```bash
# 1. Sklonuj repo główne obok
git clone https://github.com/PatrykBaranek/next-market-cybersec.git ../next-market-cybersec

# 2. Skonfiguruj zmienne (jeśli używasz Snyk)
cp .env.example .env
# uzupełnij SNYK_TOKEN, opcjonalnie

# 3. Uruchom pełną baterię dla wszystkich 3 wariantów
./run.sh all

# 4. Lub dla pojedynczego wariantu
./run.sh baseline   # wariant A
./run.sh master     # wariant B
./run.sh hardened   # wariant C

# 5. Wygeneruj raport końcowy (po wszystkich wariantach)
./run.sh report
```

## Struktura wyników

```
reports/
├── baseline/                       # wariant A
│   ├── T01-xss-stored.json
│   ├── T02-xss-reflected.json
│   ├── ...
│   ├── T12-sca.json
│   ├── P01-web-vitals.json
│   ├── zap-baseline.html
│   ├── zap-full.html
│   └── summary.json                # agregacja per wariant
├── master/                         # wariant B
│   └── ...
├── hardened/                       # wariant C
│   └── ...
    └── final/
        ├── report.md                   # raport tekstowy do wklejenia w rozdz. 8
        ├── report.html                 # interaktywna wersja z wykresami
        ├── data.json                   # surowe dane (źródło prawdy)
        ├── zap-report-baseline.html    # pełny raport ZAP (jeden na wariant)
        ├── zap-report-master.html
        ├── zap-report-hardened.html
        └── charts/
            ├── severity-stacked.png    # rozkład severity per wariant
            ├── matrix-heatmap.png      # macierz T1–T13 × 3 warianty
            ├── headers-presence.png    # heatmapa obecności nagłówków
            ├── core-web-vitals.png     # LCP, INP, CLS, FCP, TBT, TTFB
            └── ...
```

## Architektura

```
┌─────────────────────────────────────────────┐
│  run.sh (entrypoint)                        │
│   └─> docker compose up                     │
└──────────────┬──────────────────────────────┘
               │
       ┌───────┴─────────────────────┐
       │                             │
┌──────▼──────────┐         ┌────────▼──────────┐
│ orchestrator/   │         │ NextMarket app    │
│ (Python 3.11)   │◄────────┤ (target on :3000) │
└──────┬──────────┘         └────────┬──────────┘
       │                             │
       │                    ┌────────▼──────────┐
       │                    │ PostgreSQL 16     │
       │                    └───────────────────┘
       │
        ├─> ZAP 2.16 (T13 — DAST)
        ├─> sqlmap (T5)
        ├─> Snyk CLI (T12)
        ├─> Hydra (T11)
        ├─> Lighthouse (P01 — Core Web Vitals)
        └─> autocannon (P01 — load test) <!-- przyszłość -->
```

## Pojedyncze scenariusze

Każdy test można uruchomić osobno:

```bash
./run.sh test T01    # tylko Stored XSS
./run.sh test T05    # tylko SQL injection
./run.sh test T13    # tylko ZAP DAST
./run.sh test P01    # tylko Core Web Vitals (Lighthouse)
```

## Nowe w tej wersji (maj 2026)

- **T13 — ZAP DAST**: Spider + active scan przez ZAP API (`http://zap:8080`).
  Automatyczny eksport HTML raportu (base64 → zap-report-{variant}.html).
- **P01 — Core Web Vitals**: Lighthouse 3-run median na stronę z throttlingiem
  `devtools` (150 ms RTT, 1638 Kbps, 4× CPU). Strony: `/`, `/listings`, `/listings/new`.
- **Ulepszone wykresy**:
  - `severity-stacked.png` — rozkład ważności (zamiast zagregowanej liczby "zablokowanych")
  - `headers-presence.png` — heatmapa obecności nagłówków (zamiast słupkowego score)
  - `matrix-heatmap.png` — kolory według severity + colorbar + adnotacje
  - `core-web-vitals.png` — 6 metryk Lighthouse × 3 warianty (grupowany słupkowy)
- **Tryb `--mode auto|manual|both`** w runnerze — generuje skrypty bash do ręcznej reprodukcji.

## Eksport do pracy magisterskiej

```bash
./run.sh report --format=docx     # generuje docx do wklejenia
./run.sh report --format=latex    # LaTeX tabele
./run.sh report --format=all      # md + html + docx + latex + png
```
