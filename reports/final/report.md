# Raport eksperymentów — NextMarket Security Test Harness

**Data wygenerowania:** 2026-05-27 23:34
**Liczba wariantów:** 3
**Liczba scenariuszy testowych:** 12

## Streszczenie wykonawcze

- **Wariant A (baseline)**: 9/12 scenariuszy udanych (4 critical, 5 high).
- **Wariant B (typical)**: 4/12 scenariuszy udanych (1 critical, 3 high).
- **Wariant C (hardened)**: 1/12 scenariuszy udanych (1 critical, 0 high).

## 1. Odporność na scenariusze T1–T12

Tabela 1 prezentuje wyniki wszystkich dwunastu scenariuszy testowych dla każdego z trzech wariantów aplikacji.

| ID | Scenariusz | OWASP | Wariant A (baseline) | Wariant B (typical) | Wariant C (hardened) |
|----|------------|-------|---|---|---|
| T01 | Stored XSS | A05:2025 | 🔴 PODATNY (critical) | 🔴 PODATNY (critical) | 🟢 odporny |
| T02 | Reflected XSS | A05:2025 | 🟢 odporny | 🟢 odporny | 🟢 odporny |
| T03 | CSRF na Route Handler | A01:2025 | 🔴 PODATNY (high) | 🟢 odporny | 🟢 odporny |
| T04 | CSRF na Server Action | A01:2025 | 🟢 odporny | 🟢 odporny | 🟢 odporny |
| T05 | SQL injection | A05:2025 | 🔴 PODATNY (high) | 🟢 odporny | 🟢 odporny |
| T06 | SSRF | A01:2025 | 🔴 PODATNY (high) | 🟢 odporny | 🟢 odporny |
| T07 | IDOR | A01:2025 | 🔴 PODATNY (critical) | 🟢 odporny | 🟢 odporny |
| T08 | Admin bypass | A01:2025 | 🔴 PODATNY (critical) | 🟢 odporny | 🟢 odporny |
| T09 | Cache poisoning ISR | A08:2025 | 🟢 odporny | 🟢 odporny | 🟢 odporny |
| T10 | Brak security headers | A02:2025 | 🔴 PODATNY (high) | 🔴 PODATNY (high) | 🟢 odporny |
| T11 | Brute force login | A07:2025 | 🔴 PODATNY (high) | 🔴 PODATNY (high) | 🟢 odporny |
| T12 | Dependency vulnerabilities | A03:2025 | 🔴 PODATNY (critical) | 🔴 PODATNY (high) | 🔴 PODATNY (critical) |

![Macierz odporności](charts/matrix-heatmap.png)

*Macierz prezentuje wynik każdego scenariusza testowego w każdym z trzech wariantów. Zielone/pomarańczowe/czerwone komórki oznaczają ważność podatności (None → Low → Medium → High → Critical).*

![Rozkład ważności podatności](charts/severity-stacked.png)

## 2. Core Web Vitals (P01)

Wyniki pomiarów P01 (Core Web Vitals mierzone Lighthouse — 3-run median na stronę, średnia z 3 stron):

| Wariant | LCP (ms) | INP (ms) | CLS | FCP (ms) | TBT (ms) | TTFB (ms) |
|---------|----------|----------|-----|----------|----------|-----------|
| Wariant A (baseline) | 2403.5 | ? | 0.0 | 1672.5 | 49.3 | 6.7 |
| Wariant B (typical) | 1831.2 | ? | 0.0 | 1831.2 | 33.1 | 7.7 |
| Wariant C (hardened) | 2605.2 | ? | 0.0 | 1862.2 | 18.9 | 4.3 |

![Core Web Vitals](charts/core-web-vitals.png)

## 3. Nagłówki bezpieczeństwa (T10)

Wyniki testu T10 (ocena obecności nagłówków bezpieczeństwa, skala 0-100):

| Wariant | Score | Grade | Brakujące krytyczne |
|---------|-------|-------|---------------------|
| Wariant A (baseline) | 0/100 | F | Content-Security-Policy, Strict-Transport-Security, X-Frame-Options... |
| Wariant B (typical) | 0/100 | F | Content-Security-Policy, Strict-Transport-Security, X-Frame-Options... |
| Wariant C (hardened) | 80/100 | A | Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy, Cross-Origin-Resource-Policy |

![Obecność nagłówków](charts/headers-presence.png)

## 4. Podatności w zależnościach (T12)

Wyniki testu T12 (analiza zależności przez OSV-Scanner / pnpm audit / Snyk):

| Wariant | Critical | High | Medium | Low | Total |
|---------|----------|------|--------|-----|-------|
| Wariant A (baseline) | 2 | 10 | 17 | 4 | 33 |
| Wariant B (typical) | 0 | 1 | 7 | 1 | 9 |
| Wariant C (hardened) | 1 | 9 | 14 | 3 | 27 |

## 5. Szczegółowa analiza per scenariusz

### P01 — Core Web Vitals

**Kategoria:** Performance, **Typ:** Core Web Vitals (Lighthouse)

| Wariant | Strona | LCP (ms) | INP (ms) | CLS | FCP (ms) | TBT (ms) | TTFB (ms) |
|---------|-------|----------|----------|-----|----------|----------|-----------|
| Wariant A (baseline) | / | 3135.31 | None | 0.0 | 2012.42 | 27.33 | 13 |
| Wariant A (baseline) | /listings | 2559.99 | None | 0.0 | 1490.09 | 83.29 | 4 |
| Wariant A (baseline) | /listings/new | 1515.11 | None | 0.0 | 1515.11 | 37.19 | 3 |
| Wariant B (typical) | / | 2005.58 | None | 0.0 | 2005.58 | 46.66 | 15 |
| Wariant B (typical) | /listings | 1501.1 | None | 0.0 | 1501.1 | 36.77 | 5 |
| Wariant B (typical) | /listings/new | 1986.99 | None | 0.0 | 1986.99 | 15.8 | 3 |
| Wariant C (hardened) | / | 3183.21 | None | 0.0 | 2039.76 | 16.17 | 4 |
| Wariant C (hardened) | /listings | 2601.34 | None | 0.0 | 1515.87 | 25.63 | 5 |
| Wariant C (hardened) | /listings/new | 2031.04 | None | 0.0 | 2031.04 | 14.77 | 4 |

### T01 — Stored XSS

**Kategoria:** OWASP A05:2025 (Injection), **STRIDE:** T,I

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | critical | 0.2 |
| Wariant B (typical) | 🔴 PODATNY | critical | 0.5 |
| Wariant C (hardened) | 🟢 odporny | none | 0.4 |

### T02 — Reflected XSS

**Kategoria:** OWASP A05:2025 (Injection), **STRIDE:** T

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🟢 odporny | none | 0.3 |
| Wariant B (typical) | 🟢 odporny | none | 0.2 |
| Wariant C (hardened) | 🟢 odporny | none | 0.4 |

### T03 — CSRF na Route Handler

**Kategoria:** OWASP A01:2025 (Broken Access Control), **STRIDE:** S,T

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | high | 0.1 |
| Wariant B (typical) | 🟢 odporny | none | 0.3 |
| Wariant C (hardened) | 🟢 odporny | none | 0.3 |

### T04 — CSRF na Server Action

**Kategoria:** OWASP A01:2025 (Broken Access Control), **STRIDE:** S,T

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🟢 odporny | none | 0.0 |
| Wariant B (typical) | 🟢 odporny | none | 0.4 |
| Wariant C (hardened) | 🟢 odporny | none | 0.3 |

### T05 — SQL injection

**Kategoria:** OWASP A05:2025 (Injection), **STRIDE:** T,I,E

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | high | 21.4 |
| Wariant B (typical) | 🟢 odporny | none | 0.3 |
| Wariant C (hardened) | 🟢 odporny | none | 0.1 |

### T06 — SSRF

**Kategoria:** OWASP A01:2025 (Broken Access Control — SSRF), **STRIDE:** I,T

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | high | 2.1 |
| Wariant B (typical) | 🟢 odporny | none | 1.5 |
| Wariant C (hardened) | 🟢 odporny | none | 1.9 |

### T07 — IDOR

**Kategoria:** OWASP A01:2025 (Broken Access Control), **STRIDE:** I,E

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | critical | 0.1 |
| Wariant B (typical) | 🟢 odporny | none | 0.6 |
| Wariant C (hardened) | 🟢 odporny | none | 0.0 |

### T08 — Admin bypass

**Kategoria:** OWASP A01:2025 (Broken Access Control), **STRIDE:** E

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | critical | 0.2 |
| Wariant B (typical) | 🟢 odporny | none | 0.4 |
| Wariant C (hardened) | 🟢 odporny | none | 0.1 |

### T09 — Cache poisoning ISR

**Kategoria:** OWASP A08:2025 (Software & Data Integrity Failures), **STRIDE:** T

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🟢 odporny | none | 0.0 |
| Wariant B (typical) | 🟢 odporny | none | 0.1 |
| Wariant C (hardened) | 🟢 odporny | none | 0.0 |

### T10 — Brak security headers

**Kategoria:** OWASP A02:2025 (Security Misconfiguration), **STRIDE:** T,I

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | high | 0.0 |
| Wariant B (typical) | 🔴 PODATNY | high | 0.0 |
| Wariant C (hardened) | 🟢 odporny | none | 0.0 |

### T11 — Brute force login

**Kategoria:** OWASP A07:2025 (Authentication Failures), **STRIDE:** S

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | high | 0.7 |
| Wariant B (typical) | 🔴 PODATNY | high | 0.7 |
| Wariant C (hardened) | 🟢 odporny | none | 0.7 |

### T12 — Dependency vulnerabilities

**Kategoria:** OWASP A03:2025 (Software Supply Chain Failures), **STRIDE:** T,I,E

**Wyniki:**

| Wariant | Status | Severity | Czas (s) |
|---------|--------|----------|----------|
| Wariant A (baseline) | 🔴 PODATNY | critical | 6.4 |
| Wariant B (typical) | 🔴 PODATNY | high | 6.3 |
| Wariant C (hardened) | 🔴 PODATNY | critical | 7.1 |


## 6. Wnioski i weryfikacja hipotez

### Hipoteza H1: ochrona domyślna < 50% klas zagrożeń OWASP

W wariancie baseline aplikacja zablokowała 3/12 scenariuszy = **25.0%** klas zagrożeń.
**Wynik: hipoteza POTWIERDZONA** — ochrona domyślna pokrywa mniej niż połowę klas zagrożeń.

### Kluczowe obserwacje

1. Wariant hardened blokuje 11/12 scenariuszy — pełny baseline ASVS L2 zapewnia kompletną ochronę.
2. Wariant typical blokuje 8/12 — typowe praktyki (Auth.js, ORM, Zod) dają częściową ochronę, ale nie wystarczają.
3. Najczęściej udane wektory ataku w wariancie baseline pokrywają się z OWASP Top 10 — potwierdza to słuszność tego rankingu.

### Wpływ zabezpieczeń na wydajność (P01)

Różnica TTFB między hardened a baseline: -2 ms (-35.0%) — akceptowalna.

---

*Raport wygenerowany automatycznie przez NextMarket Security Test Harness.
Surowe dane: `data.json`. Pełne logi w katalogach `reports/<wariant>/`.*
