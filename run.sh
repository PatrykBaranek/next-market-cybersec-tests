#!/usr/bin/env bash
# run.sh — entry point dla NextMarket Security Test Harness
# Usage:
#   ./run.sh all                 — uruchom wszystkie testy dla wszystkich 3 wariantów
#   ./run.sh <variant>           — uruchom dla konkretnego wariantu (baseline|master|hardened)
#   ./run.sh test <T01-T12>  — uruchom pojedynczy test dla aktualnego wariantu
#   ./run.sh report [--format=md|html|docx|latex|all]
#   ./run.sh clean               — usuń wszystkie raporty i kontenery

set -euo pipefail

# ============================================================
# Configuration
# ============================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_REPO="${APP_REPO:-${SCRIPT_DIR}/../nextmarket}"
REPORTS_DIR="${SCRIPT_DIR}/reports"
COMPOSE_FILE="${SCRIPT_DIR}/docker/docker-compose.yml"

# Mapping wariantów → gałąź Git
declare -A VARIANTS=(
    [baseline]="baseline"
    [master]="master"
    [hardened]="hardened"
)

# Mapping wariantów → label w raporcie
declare -A VARIANT_LABELS=(
    [baseline]="Wariant A (baseline)"
    [master]="Wariant B (typical)"
    [hardened]="Wariant C (hardened)"
)

# Kolory terminalowe
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# ============================================================
# Helpers
# ============================================================
log()  { echo -e "${BLUE}[$(date +%H:%M:%S)]${NC} $*"; }
ok()   { echo -e "${GREEN}[✓]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
err()  { echo -e "${RED}[✗]${NC} $*" >&2; }

check_prerequisites() {
    log "Sprawdzanie wymagań..."
    command -v docker >/dev/null 2>&1 || { err "Brak Dockera"; exit 1; }
    command -v docker compose >/dev/null 2>&1 || \
        command -v docker-compose >/dev/null 2>&1 || \
        { err "Brak Docker Compose"; exit 1; }
    command -v python3 >/dev/null 2>&1 || { err "Brak Python 3"; exit 1; }
    [ -d "$APP_REPO" ] || { err "Brak repo aplikacji: $APP_REPO (ustaw APP_REPO=...)"; exit 1; }
    ok "Wymagania OK"
}

checkout_variant() {
    local variant="$1"
    local branch="${VARIANTS[$variant]:-}"
    [ -n "$branch" ] || { err "Nieznany wariant: $variant"; exit 1; }

    log "Przełączanie na gałąź: $branch"
    (cd "$APP_REPO" && git fetch && git checkout "$branch" && git pull) || {
        err "Nie udało się przełączyć na gałąź $branch"
        exit 1
    }
    ok "Aktywna gałąź: $branch"
}

start_stack() {
    local variant="$1"
    log "Uruchamianie stosu Docker dla wariantu: $variant"

    export VARIANT="$variant"
    export APP_REPO

    docker compose -f "$COMPOSE_FILE" down -v 2>/dev/null || true
    docker compose -f "$COMPOSE_FILE" up -d --build

    log "Oczekiwanie na gotowość aplikacji (max 120s)..."
    for i in {1..60}; do
        if curl -sf http://localhost:3000/api/health >/dev/null 2>&1 || \
           curl -sf http://localhost:3000 >/dev/null 2>&1; then
            ok "Aplikacja odpowiada"
            return 0
        fi
        sleep 2
    done
    err "Aplikacja nie odpowiada po 120s"
    docker compose -f "$COMPOSE_FILE" logs --tail=50 app
    exit 1
}

stop_stack() {
    log "Zatrzymywanie stosu Docker..."
    docker compose -f "$COMPOSE_FILE" down -v 2>/dev/null || true
}

seed_database() {
    # Schema push and seed are handled by the 'migrate' Docker Compose service,
    # which runs as a prerequisite before the 'app' service starts.
    log "Baza danych zainicjowana przez serwis 'migrate'."
}

run_variant() {
    local variant="$1"
    local out_dir="${REPORTS_DIR}/${variant}"
    mkdir -p "$out_dir"

    log "=== Rozpoczynanie testów dla wariantu: ${VARIANT_LABELS[$variant]} ==="
    local start_time=$(date +%s)

    checkout_variant "$variant"
    start_stack "$variant"
    seed_database

    # Uruchom orchestrator Python
    docker compose -f "$COMPOSE_FILE" run --rm orchestrator \
        python3 -m orchestrator.runner \
        --variant "$variant" \
        --output-dir "/reports/$variant" \
        --target "http://app:3000"

    stop_stack

    local elapsed=$(( $(date +%s) - start_time ))
    ok "Wariant $variant ukończony w ${elapsed}s"
}

# ============================================================
# Commands
# ============================================================

cmd_all() {
    check_prerequisites
    mkdir -p "$REPORTS_DIR"
    local total_start=$(date +%s)

    for variant in baseline master hardened; do
        run_variant "$variant"
    done

    log "Generowanie raportu końcowego..."
    cmd_report

    local total=$(( $(date +%s) - total_start ))
    ok "Cała bateria ukończona w ${total}s ($(($total / 60)) min)"
    ok "Raport: ${REPORTS_DIR}/final/report.md"
}

cmd_variant() {
    local variant="$1"
    check_prerequisites
    mkdir -p "$REPORTS_DIR"
    run_variant "$variant"
}

cmd_test() {
    local test_id="$1"
    local variant="${2:-$(get_current_variant)}"

    check_prerequisites
    log "Uruchamianie pojedynczego testu: $test_id dla wariantu $variant"

    start_stack "$variant"
    seed_database

    docker compose -f "$COMPOSE_FILE" run --rm orchestrator \
        python3 -m orchestrator.runner \
        --variant "$variant" \
        --output-dir "/reports/$variant" \
        --target "http://app:3000" \
        --only "$test_id"

    stop_stack
}

cmd_report() {
    local format="${1:-all}"
    log "Generowanie raportu końcowego (format: $format)..."

    mkdir -p "${REPORTS_DIR}/final"

    docker compose -f "$COMPOSE_FILE" run --rm orchestrator \
        python3 -m orchestrator.report \
        --reports-dir /reports \
        --output-dir /reports/final \
        --format "$format"

    ok "Raport wygenerowany: ${REPORTS_DIR}/final/"
    ls -la "${REPORTS_DIR}/final/" 2>/dev/null || true
}

cmd_clean() {
    warn "To usunie wszystkie raporty i kontenery. Kontynuować? [y/N]"
    read -r answer
    [[ "$answer" =~ ^[Yy]$ ]] || { log "Anulowano"; exit 0; }

    docker compose -f "$COMPOSE_FILE" down -v 2>/dev/null || true
    rm -rf "$REPORTS_DIR"
    ok "Wyczyszczone"
}

get_current_variant() {
    (cd "$APP_REPO" && git branch --show-current)
}

# ============================================================
# Main
# ============================================================

cmd="${1:-help}"
shift || true

case "$cmd" in
    all)
        cmd_all "$@"
        ;;
    baseline|master|hardened)
        cmd_variant "$cmd" "$@"
        ;;
    test)
        [ $# -ge 1 ] || { err "Usage: ./run.sh test <T01-T12>"; exit 1; }
        cmd_test "$@"
        ;;
    report)
        # Wsparcie dla --format=xxx
        format="all"
        for arg in "$@"; do
            case $arg in
                --format=*) format="${arg#*=}" ;;
            esac
        done
        cmd_report "$format"
        ;;
    clean)
        cmd_clean
        ;;
    help|--help|-h)
        cat <<EOF
NextMarket Security Test Harness

Usage:
  ./run.sh all                 — wszystkie testy dla wszystkich 3 wariantów
  ./run.sh <variant>           — pojedynczy wariant (baseline|master|hardened)
  ./run.sh test <T01-T12>  — pojedynczy test
  ./run.sh report [--format=md|html|docx|latex|all]
  ./run.sh clean               — wyczyść raporty

Environment variables:
  APP_REPO   — ścieżka do repo NextMarket (domyślnie ../next-market-cybersec)
  SNYK_TOKEN — token Snyk (opcjonalnie, dla T12)
EOF
        ;;
    *)
        err "Nieznana komenda: $cmd"
        exit 1
        ;;
esac
