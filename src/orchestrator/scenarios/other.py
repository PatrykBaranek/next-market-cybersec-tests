"""T09: Cache poisoning, T10: Headers, T11: Brute force (Hydra), T12: SCA, T13: ZAP DAST."""
import base64
import json
import logging
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

from ..base import BaseScenario, ScenarioResult

log = logging.getLogger(__name__)


class T09_CachePoisoning(BaseScenario):
    """T09: on-demand ISR revalidation bez poprawnego tokenu.

    Ulepszona: nie zakłada 404 = "nie istnieje". Zamiast tego sprawdza:
    - czy endpoint istnieje (GET daje inny kod niż 404)
    - czy zwraca inny status z tokenem vs bez
    - próbuje różnych ścieżek rewalidacji
    - sprawdza poprawność odpowiedzi (np. JSON zamiast Next.js 404 strony)
    """

    id = "T09"
    name = "Cache poisoning ISR"
    category = "OWASP A08:2025 (Software & Data Integrity Failures)"
    stride = ["T"]

    REVALIDATE_PATHS = ["/api/revalidate", "/api/revalidate/", "/api/revalidate?secret="]

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []
        import os

        body = {"path": "/listings"}
        found_endpoint = False
        any_unauthenticated_access = False

        for revalidate_url in [f"{self.target_url}{p}" for p in self.REVALIDATE_PATHS]:
            steps.append(f"\n--- Test: POST {revalidate_url} ---")
            try:
                # 1. Bez tokenu
                no_token = requests.post(revalidate_url, json=body, timeout=10)
                steps.append(f"  [no token] -> HTTP {no_token.status_code}")

                # 2. Ze złym tokenem
                wrong_token = requests.post(revalidate_url, json=body,
                                            headers={"x-revalidate-token": "wrong"}, timeout=10)
                steps.append(f"  [wrong token] -> HTTP {wrong_token.status_code}")

                # 3. Sprawdź GET (niektóre warianty mają GET endpoint z parametrem)
                get_resp = requests.get(revalidate_url, timeout=10)
                steps.append(f"  [GET] -> HTTP {get_resp.status_code}")

                # 4. Sprawdź czy zwraca JSON (oznaka działającego API)
                is_json_api = False
                try:
                    no_token.json()
                    is_json_api = True
                except Exception:
                    pass

                # 5. Sprawdź czy istnieje bez względu na kod błędu
                #    (404 z JSON API różni się od 404 strony Next.js)
                is_nextjs_404 = "This page could not be found" in no_token.text or no_token.status_code == 404 and not is_json_api

                if not is_nextjs_404:
                    found_endpoint = True
                    steps.append(f"  Endpoint istnieje (JSON API: {is_json_api})")

                # 6. Podatność: endpoint zwraca coś innego niż 403
                #    401/200/500 = brak ochrony
                if no_token.status_code != 403 or wrong_token.status_code != 403:
                    if not is_nextjs_404:
                        # Endpoint istnieje i nie ma ochrony
                        any_unauthenticated_access = True
                        step_msg = f"  🔴 Endpoint dostępny bez tokenu (no_token={no_token.status_code}, wrong={wrong_token.status_code})"
                        steps.append(step_msg)
                else:
                    steps.append("  🟢 403 na obu — endpoint chroniony")

            except requests.ConnectionError:
                steps.append(f"  Connection error — endpoint nie istnieje")
            except Exception as e:
                steps.append(f"  Błąd: {e}")

        # Sprawdź też czy jest REVALIDATION_SECRET w env
        secret = os.environ.get("REVALIDATION_SECRET")
        correct_status = None
        if secret and found_endpoint:
            try:
                correct = requests.post(
                    f"{self.target_url}/api/revalidate", json=body,
                    headers={"x-revalidate-token": secret}, timeout=10
                )
                correct_status = correct.status_code
                steps.append(f"\nPOST /api/revalidate [correct token] -> {correct.status_code}")
            except Exception:
                pass

        result.exploited = any_unauthenticated_access
        result.severity = "high" if result.exploited else "none"
        result.evidence = {
            "found_endpoint": found_endpoint,
            "unauthenticated_access": any_unauthenticated_access,
            "correct_token_status": correct_status,
            "paths_tested": self.REVALIDATE_PATHS,
        }
        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    def manual_steps(self) -> list[str]:
        return [
            "# === T09: Cache Poisoning ISR (manual) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# Try revalidation without token",
            f'curl -s -o /dev/null -w "%{{http_code}}" -X POST \\',
            f'  {self.target_url}/api/revalidate \\',
            '  -H "Content-Type: application/json" \\',
            r"""  -d '{"path":"/listings"}'""",
            "",
            "# Try with wrong token",
            f'curl -s -o /dev/null -w "%{{http_code}}" -X POST \\',
            f'  {self.target_url}/api/revalidate \\',
            '  -H "Content-Type: application/json" \\',
            '  -H "x-revalidate-token: wrong" \\',
            r"""  -d '{"path":"/listings"}'""",
            "",
            "# If 200 (not 403/404) → VULNERABLE | If 403 → MITIGATED",
        ]


SECURITY_HEADERS = {
    "Content-Security-Policy":           {"required": True,  "score": 25},
    "Strict-Transport-Security":         {"required": True,  "score": 15},
    "X-Frame-Options":                   {"required": True,  "score": 10},
    "X-Content-Type-Options":            {"required": True,  "score": 10},
    "Referrer-Policy":                   {"required": True,  "score": 10},
    "Permissions-Policy":                {"required": False, "score": 10},
    "Cross-Origin-Opener-Policy":        {"required": False, "score": 7},
    "Cross-Origin-Embedder-Policy":      {"required": False, "score": 7},
    "Cross-Origin-Resource-Policy":      {"required": False, "score": 6},
}


class T10_SecurityHeaders(BaseScenario):
    """T10: ocena obecności i jakości nagłówków bezpieczeństwa.

    Inspirowane Mozilla Observatory: 100 punktów = pełen baseline.
    `exploited=True` oznacza że nagłówki SĄ NIEKOMPLETNE (luka aktywna).
    """

    id = "T10"
    name = "Brak security headers"
    category = "OWASP A02:2025 (Security Misconfiguration)"
    stride = ["T", "I"]

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []

        r = requests.get(f"{self.target_url}/listings", timeout=10)
        present_headers = {k.lower(): v for k, v in r.headers.items()}

        score = 100
        per_header = {}
        for header, cfg in SECURITY_HEADERS.items():
            val = present_headers.get(header.lower())
            present = val is not None
            per_header[header] = {"present": present, "value": val}
            if not present:
                score -= cfg["score"]

        score = max(0, score)

        # Klasyfikacja jak Mozilla Observatory
        if score >= 90:
            grade = "A+"
        elif score >= 80:
            grade = "A"
        elif score >= 70:
            grade = "B"
        elif score >= 60:
            grade = "C"
        elif score >= 50:
            grade = "D"
        else:
            grade = "F"

        result.exploited = score < 70  # brak headers = "atak udany"
        if result.exploited and score < 30:
            result.severity = "high"
        elif result.exploited and score < 60:
            result.severity = "medium"
        elif result.exploited:
            result.severity = "low"
        else:
            result.severity = "none"

        missing = [h for h, info in per_header.items() if not info["present"]]
        steps.append(f"Score: {score}/100, Grade: {grade}")
        steps.append(f"Present: {sum(1 for h in per_header.values() if h['present'])}/{len(per_header)}")
        steps.append(f"Missing: {', '.join(missing) if missing else 'none'}")
        if missing:
            steps.append(f"  ⚠ Brakujące: {', '.join(missing)}")

        result.evidence = {
            "score": score,
            "grade": grade,
            "headers": per_header,
        }
        result.steps_taken = steps
        result.raw_output = f"Score: {score}/100, Grade: {grade}\n\n" + json.dumps(per_header, indent=2)
        return result

    def manual_steps(self) -> list[str]:
        return [
            "# === T10: Security Headers (manual check) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# Check all security headers",
            f'curl -s -I "{self.target_url}/listings" | grep -iE "^(content-security-policy|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|cross-origin)"',
            "",
            "# Missing headers = misconfiguration",
            "# Required: CSP, HSTS, XFO, X-Content-Type-Options, Referrer-Policy",
            "# Bonus: Permissions-Policy, COOP, COEP, CORP",
        ]


class T11_BruteForce(BaseScenario):
    """T11: próby logowania z błędnymi hasłami.

    Używa Hydra (zainstalowanego w obrazie Docker) dla realistycznego
    testu brute-force, z fallbackiem do Python ThreadPoolExecutor.
    """

    id = "T11"
    name = "Brute force login"
    category = "OWASP A07:2025 (Authentication Failures)"
    stride = ["S"]

    ATTEMPTS = 200
    THREADS = 10

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []
        password_found = False
        evidence: dict = {}

        # Hydra: sprawdza czy uda się odgadnąć hasło (osobny wektor)
        try:
            hydra_result = self._try_hydra()
            if hydra_result is not None:
                steps.extend(hydra_result["steps"])
                password_found = hydra_result["password_found"]
                evidence["hydra"] = hydra_result["evidence"]
                if password_found:
                    steps.append("🔴 Hydra: hasło odgadnięte!")
        except FileNotFoundError:
            steps.append("Hydra not installed")
        except Exception as e:
            steps.append(f"Hydra error: {e}")

        # Python ThreadPoolExecutor: sprawdza rate limiting (429)
        # TO JEST GŁÓWNY TEST — działa zawsze, niezależnie od Hydra
        steps.append("\n=== Rate limiting check (Python) ===")
        url = f"{self.target_url}/api/login" if self.variant == "baseline" else f"{self.target_url}/api/auth/callback/credentials"
        passwords = [f"WrongPass{i}!" for i in range(self.ATTEMPTS)]

        csrf = ""
        try:
            if self.variant != "baseline":
                csrf = requests.get(f"{self.target_url}/api/auth/csrf", timeout=10).json().get("csrfToken", "")
        except Exception:
            pass

        status_counts = {"200": 0, "302": 0, "401": 0, "429": 0, "other": 0}
        response_times = []

        def attempt(pw):
            t0 = time.time()
            try:
                if self.variant == "baseline":
                    request_kwargs = {"json": {"email": "jan@nextmarket.test", "password": pw}}
                else:
                    request_kwargs = {
                        "data": {
                            "email": "jan@nextmarket.test",
                            "password": pw,
                            "csrfToken": csrf,
                        },
                        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    }

                r = requests.post(url, timeout=10, allow_redirects=False, **request_kwargs)
                dt = time.time() - t0
                code = str(r.status_code)
                key = code if code in status_counts else "other"
                return key, dt
            except Exception:
                return "other", time.time() - t0

        start = time.time()
        with ThreadPoolExecutor(max_workers=self.THREADS) as ex:
            for status, dt in ex.map(attempt, passwords):
                status_counts[status] += 1
                response_times.append(dt)
        total = time.time() - start

        avg_ms = sum(response_times) / len(response_times) * 1000 if response_times else 0
        blocked = status_counts["429"]
        accepted = status_counts["401"] + status_counts["302"] + status_counts["200"]
        block_rate = blocked / self.ATTEMPTS if self.ATTEMPTS else 0

        # exploited = hasło odgadnięte LUB brak rate limitingu
        no_rate_limit = block_rate < 0.5
        result.exploited = password_found or no_rate_limit

        if password_found:
            result.severity = "critical"
        elif no_rate_limit:
            result.severity = "high" if block_rate < 0.1 else "medium"
        else:
            result.severity = "none"

        evidence["rate_limit"] = {
            "attempts": self.ATTEMPTS,
            "duration_seconds": round(total, 2),
            "throughput_per_second": round(self.ATTEMPTS / total, 2),
            "status_distribution": status_counts,
            "blocked_429": blocked,
            "block_rate_percent": round(block_rate * 100, 1),
            "average_response_ms": round(avg_ms, 1),
            "no_rate_limit": no_rate_limit,
        }

        steps.append(f"\nWykonano {self.ATTEMPTS} prób w {total:.1f}s")
        steps.append(f"Rozkład: {status_counts}")
        steps.append(f"Zablokowanych (429): {blocked} ({block_rate * 100:.1f}%)")
        steps.append(f"Brak rate limitu: {no_rate_limit}")

        result.evidence = evidence
        result.raw_output = "\n".join(steps)
        result.steps_taken = steps
        return result

    def _try_hydra(self) -> dict | None:
        """Próba użycia Hydra do brute-force. Zwraca None jeśli Hydra nie dostępna."""
        # Sprawdź czy Hydra istnieje
        try:
            subprocess.run(["hydra", "--version"], capture_output=True, timeout=5)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None

        steps = []
        steps.append("=== Hydra brute-force ===")

        # Generuj listę haseł
        wordlist_path = "/tmp/hydra-wordlist.txt"
        with open(wordlist_path, "w") as f:
            for i in range(self.ATTEMPTS):
                f.write(f"WrongPass{i}!\n")

        host = self.target_url.replace("http://", "").replace("https://", "")
        login_endpoint = "/api/login" if self.variant == "baseline" else "/api/auth/callback/credentials"

        if self.variant == "baseline":
            # Baseline: JSON POST — Hydra wspiera form-urlencoded lepiej
            cmd = [
                "hydra", "-l", "jan@nextmarket.test", "-P", wordlist_path,
                host, "http-post-form",
                f"{login_endpoint}:email=jan@nextmarket.test&password=^PASS^:F=401",
                "-t", "4", "-f", "-I", "-o", "/tmp/hydra-out.txt",
            ]
        else:
            # Auth.js: potrzebuje CSRF token
            cmd = [
                "hydra", "-l", "jan@nextmarket.test", "-P", wordlist_path,
                host, "http-post-form",
                f"{login_endpoint}:email=jan@nextmarket.test&password=^PASS^&csrfToken=CSRF&callbackUrl=/&json=true:H=Content-Type: application/x-www-form-urlencoded:F=error",
                "-t", "4", "-f", "-I", "-o", "/tmp/hydra-out.txt",
            ]

        steps.append(f"Running: {' '.join(cmd)}")
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        output = proc.stdout + proc.stderr
        steps.append(output[-1000:])

        password_found = False
        if os.path.exists("/tmp/hydra-out.txt"):
            with open("/tmp/hydra-out.txt") as f:
                content = f.read()
                password_found = "password:" in content.lower() or "host:" in content.lower()
                if password_found:
                    steps.append("🔴 Hydra: hasło znalezione!")
                else:
                    steps.append("🟢 Hydra: wszystkie próby odrzucone")

        return {
            "password_found": password_found,
            "steps": steps,
            "evidence": {
                "tool": "hydra",
                "password_found": password_found,
                "hydra_output": output[-500:],
            },
        }

    def manual_steps(self) -> list[str]:
        return [
            "# === T11: Brute Force login (manual reproduction) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# 1. Generate password list",
            'seq 1 50 | while read n; do echo "WrongPass${n}!"; done > /tmp/passwords.txt',
            "",
            "# 2. Run Hydra against login",
            f'hydra -l jan@nextmarket.test -P /tmp/passwords.txt \\',
            f'  "$(echo {self.target_url} | sed \'s|https\\?://||\')" \\',
            '  http-post-form \\',
            '  "/api/auth/callback/credentials:email=jan@nextmarket.test&password=^PASS^&csrfToken=CSRF:H=Content-Type: application/x-www-form-urlencoded:F=error" \\',
            '  -t 4 -f -I',
            "",
            "# 3. Or use a simple bash loop",
            f'for i in $(seq 1 20); do',
            f'  CSRF=$(curl -s {self.target_url}/api/auth/csrf | grep -oP \'"csrfToken":"([^"]+)"\' | cut -d\'"\' -f4)',
            f'  curl -s -X POST {self.target_url}/api/auth/callback/credentials \\',
            '    -d "email=jan@nextmarket.test&password=WrongPass${i}!&csrfToken=$CSRF" \\',
            '    -w "Attempt $i: %{http_code}\\n" -o /dev/null',
            'done',
            "",
            "# If all return 302/401 and none return 429 → VULNERABLE (no rate limiting)",
        ]


import os  # needed for _try_hydra


class T12_SCA(BaseScenario):
    """T12: analiza zależności (Snyk + OSV-Scanner + pnpm audit).

    Wymaga zamontowanego /app-repo z lockfile.
    """

    id = "T12"
    name = "Dependency vulnerabilities"
    category = "OWASP A03:2025 (Software Supply Chain Failures)"
    stride = ["T", "I", "E"]

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []
        repo_path = "/app-repo"

        critical = 0
        high = 0
        medium = 0
        low = 0
        tools_used = []

        # Tool 1: OSV-Scanner
        try:
            proc = subprocess.run(
                ["osv-scanner", "--format=json", f"--lockfile=pnpm-lock.yaml:{repo_path}/pnpm-lock.yaml"],
                capture_output=True, text=True, timeout=120
            )
            if proc.stdout:
                osv = json.loads(proc.stdout)
                for r_data in osv.get("results", []):
                    for pkg in r_data.get("packages", []):
                        for vuln in pkg.get("vulnerabilities", []):
                            sev = vuln.get("database_specific", {}).get("severity", "").lower()
                            if sev == "critical":
                                critical += 1
                            elif sev == "high":
                                high += 1
                            elif sev in ("medium", "moderate"):
                                medium += 1
                            else:
                                low += 1
                tools_used.append("osv-scanner")
                steps.append(f"OSV-Scanner: {critical} crit, {high} high, {medium} med, {low} low")
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
            steps.append(f"OSV-Scanner pominięty: {e}")

        # Tool 2: pnpm audit
        try:
            proc = subprocess.run(
                ["pnpm", "audit", "--json"],
                capture_output=True, text=True, timeout=120,
                cwd=repo_path,
            )
            audit = json.loads(proc.stdout) if proc.stdout else {}
            meta = audit.get("metadata", {}).get("vulnerabilities", {})
            if meta:
                if not tools_used:
                    critical = meta.get("critical", 0)
                    high = meta.get("high", 0)
                    medium = meta.get("moderate", 0)
                    low = meta.get("low", 0)
                tools_used.append("pnpm-audit")
                steps.append(f"pnpm audit: {meta}")
        except Exception as e:
            steps.append(f"pnpm audit pominięty: {e}")

        # Tool 3: CycloneDX SBOM
        try:
            sbom_path = Path("/tmp/nextmarket-sbom.json")
            proc = subprocess.run(
                ["cyclonedx-npm", "--output-file", str(sbom_path), "--ignore-npm-errors"],
                capture_output=True, text=True, timeout=120,
                cwd=repo_path,
            )
            if proc.returncode == 0 and sbom_path.exists():
                tools_used.append("cyclonedx")
                steps.append(f"CycloneDX: SBOM wygenerowany ({sbom_path.stat().st_size} bytes)")
            else:
                steps.append(f"CycloneDX pominięty: {proc.stderr[-300:]}")
        except Exception as e:
            steps.append(f"CycloneDX pominięty: {e}")

        # Tool 4: Snyk (jeśli token dostępny)
        if os.environ.get("SNYK_TOKEN"):
            try:
                proc = subprocess.run(
                    ["snyk", "test", "--json", "--severity-threshold=low"],
                    capture_output=True, text=True, timeout=180,
                    cwd=repo_path,
                )
                if proc.stdout:
                    snyk = json.loads(proc.stdout)
                    snyk_crit = sum(1 for v in snyk.get("vulnerabilities", []) if v.get("severity") == "critical")
                    snyk_high = sum(1 for v in snyk.get("vulnerabilities", []) if v.get("severity") == "high")
                    tools_used.append("snyk")
                    steps.append(f"Snyk: critical={snyk_crit}, high={snyk_high}")
            except Exception as e:
                steps.append(f"Snyk pominięty: {e}")

        total = critical + high + medium + low
        result.exploited = critical > 0 or high > 0
        if critical > 0:
            result.severity = "critical"
        elif high > 0:
            result.severity = "high"
        elif medium > 0:
            result.severity = "medium"
        else:
            result.severity = "none"

        result.evidence = {
            "tools_used": tools_used,
            "vulnerabilities": {
                "critical": critical,
                "high": high,
                "medium": medium,
                "low": low,
                "total": total,
            },
        }
        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    def manual_steps(self) -> list[str]:
        return [
            "# === T12: Dependency Vulnerabilities (manual) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# 1. OSV-Scanner (Google, no API key needed)",
            "osv-scanner --format=json --lockfile=pnpm-lock.yaml:./pnpm-lock.yaml | jq '.results[].packages[].vulnerabilities[] | {id: .id, severity: .database_specific.severity}'",
            "",
            "# 2. pnpm audit",
            "pnpm audit --json | jq '.metadata.vulnerabilities'",
            "",
            "# 3. Snyk (if token available)",
            "snyk test --json --severity-threshold=low | jq '.vulnerabilities[] | {id: .id, severity: .severity, title: .title}'",
            "",
            "# If critical or high vulns found → VULNERABLE",
        ]



class DAST_ZAP(BaseScenario):
    """T13: DAST — OWASP ZAP spider + active scan wszystkich endpointów."""

    id = "DAST"
    name = "ZAP Active Scan"
    category = "OWASP (DAST Verification)"
    stride = ["T", "I", "R"]

    # ZAP risk → severity w ScenarioResult
    _RISK_TO_SEV = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "none"}

    def _wait_zap(self, zap_url: str, timeout: int = 120) -> bool:
        """Czekaj aż ZAP API odpowie."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                r = requests.get(f"{zap_url}/JSON/core/view/version/", timeout=5)
                if r.status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(3)
        return False

    def _poll(self, url: str, field: str = "status", target: str = "100",
              interval: int = 5, max_iter: int = 120) -> bool:
        """Polluj endpoint aż pole `field` osiągnie `target`."""
        for _ in range(max_iter):
            try:
                r = requests.get(url, timeout=10)
                if r.json().get(field) == target:
                    return True
            except Exception:
                pass
            time.sleep(interval)
        return False

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []
        zap_url = os.environ.get("ZAP_API", "http://zap:8080").rstrip("/")
        target = self.target_url.rstrip("/")

        try:
            # 1. Czekaj na ZAP
            steps.append(f"ZAP API: {zap_url}  Target: {target}")
            if not self._wait_zap(zap_url, timeout=120):
                result.error = "ZAP nie odpowiada po 120 s"
                result.steps_taken = steps
                return result
            zap_ver = requests.get(f"{zap_url}/JSON/core/view/version/", timeout=5).json().get("version", "?")
            steps.append(f"✓ ZAP ready v{zap_ver}")

            # 2. Nowa sesja (czyste środowisko)
            requests.get(f"{zap_url}/JSON/core/action/newSession/?name=scan_{self.variant}&overwrite=true", timeout=10)
            steps.append("✓ Nowa sesja ZAP")

            # 3. Spider
            steps.append(f"→ Spider: {target}")
            r = requests.get(
                f"{zap_url}/JSON/spider/action/scan/",
                params={"url": target, "maxChildren": "15", "recurse": "true"},
                timeout=30,
            )
            spider_id = r.json().get("scan", "0")
            for i in range(72):   # max 6 min
                time.sleep(5)
                try:
                    pct = requests.get(f"{zap_url}/JSON/spider/view/status/?scanId={spider_id}", timeout=10).json().get("status", "0")
                    if i % 6 == 0:
                        steps.append(f"  Spider: {pct}%")
                    if pct == "100":
                        break
                except Exception:
                    pass
            steps.append("✓ Spider zakończony")

            # 4. Ajax spider (SPA coverage)
            steps.append("→ Ajax spider: /listings")
            requests.get(
                f"{zap_url}/JSON/ajaxSpider/action/scan/",
                params={"url": f"{target}/listings", "subtreeOnly": "true"},
                timeout=30,
            )
            time.sleep(30)  # 30 s wystarczy dla SPA
            requests.get(f"{zap_url}/JSON/ajaxSpider/action/stop/", timeout=10)
            steps.append("✓ Ajax spider zakończony")

            # 5. Active scan
            steps.append("→ Active scan")
            r = requests.get(
                f"{zap_url}/JSON/ascan/action/scan/",
                params={"url": target, "recurse": "true", "scanPolicyName": ""},
                timeout=30,
            )
            ascan_id = r.json().get("scan", "0")
            for i in range(144):  # max 12 min
                time.sleep(5)
                try:
                    pct = requests.get(f"{zap_url}/JSON/ascan/view/status/?scanId={ascan_id}", timeout=10).json().get("status", "0")
                    if i % 12 == 0:
                        steps.append(f"  Active scan: {pct}%")
                    if pct == "100":
                        break
                except Exception:
                    pass
            steps.append("✓ Active scan zakończony")

            # 6. Pobierz alerty
            r = requests.get(
                f"{zap_url}/JSON/alert/view/alerts/",
                params={"baseurl": target, "start": "0", "count": "1000"},
                timeout=30,
            )
            alerts = r.json().get("alerts", [])

            by_risk: dict[str, int] = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
            for a in alerts:
                risk = a.get("risk", "Informational")
                by_risk[risk] = by_risk.get(risk, 0) + 1

            steps.append(
                f"✓ Alerty: High={by_risk['High']} Medium={by_risk['Medium']}"
                f" Low={by_risk['Low']} Info={by_risk['Informational']}"
            )

            # 7. Określ exploited/severity
            for risk in ("High", "Medium", "Low"):
                if by_risk[risk] > 0:
                    result.exploited = (risk in ("High", "Medium"))
                    result.severity = self._RISK_TO_SEV[risk]
                    break

            # 8. Zapisz evidence (top 10 alertów High)
            high_alerts = [
                {"name": a.get("name"), "url": a.get("url", ""), "param": a.get("param", ""), "solution": a.get("solution", "")[:200]}
                for a in alerts if a.get("risk") == "High"
            ][:10]

            result.evidence = {
                "zap_version": zap_ver,
                "zap_url": zap_url,
                "alert_count": len(alerts),
                "alerts_by_risk": by_risk,
                "high_alerts": high_alerts,
            }

        except Exception as e:
            result.error = str(e)
            steps.append(f"❌ Błąd: {e}")

        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    def manual_steps(self) -> list[str]:
        return [
            "# === T13: ZAP Active Scan (manual) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# 1. Spider",
            f'curl "http://localhost:8080/JSON/spider/action/scan/?url={self.target_url}&maxChildren=15"',
            "# 2. Active scan",
            f'curl "http://localhost:8080/JSON/ascan/action/scan/?url={self.target_url}&recurse=true"',
            "# 3. Pobierz alerty",
            f'curl "http://localhost:8080/JSON/alert/view/alerts/?baseurl={self.target_url}" | jq \'.alerts[] | select(.risk == "High") | .name\'',
        ]


class SAST_Semgrep(BaseScenario):
    """SAST: statyczna analiza kodu źródłowego narzędziem Semgrep."""

    id = "SAST"
    name = "Semgrep SAST"
    category = "SAST (Static Application Security Testing)"
    stride = ["T", "I"]

    # Semgrep severity → severity w ScenarioResult
    _SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []

        app_repo = os.environ.get("APP_REPO_PATH", "/app-repo")
        steps.append(f"Semgrep SAST: {app_repo}  Variant: {self.variant}")

        try:
            cmd = [
                "semgrep", "scan",
                app_repo,
                "--config", "r/javascript.lang.security",
                "--config", "r/typescript.lang.security",
                "--config", "r/javascript.framework.nextjs",
                "--config", "r/generic.secrets.security",
                "--json",
                "--timeout", "300",
                "--max-memory", "2000",
                "--no-git-ignore",
                "--exclude", "node_modules",
                "--exclude", ".next",
                "--exclude", "*.min.js",
            ]
            steps.append(f"Cmd: {' '.join(cmd)}")

            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,
            )

            # Semgrep zwraca exit code 1 gdy są findings — to nie jest błąd
            if proc.returncode not in (0, 1):
                result.error = f"Semgrep exit code {proc.returncode}: {proc.stderr[:200]}"
                result.steps_taken = steps
                return result

            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError:
                result.error = f"Semgrep nie zwrócił JSON: {proc.stdout[:200]}"
                result.steps_taken = steps
                return result

            findings = data.get("results", [])
            errors = data.get("errors", [])

            # Zlicz findings wg severity
            by_sev: dict[str, int] = {"ERROR": 0, "WARNING": 0, "INFO": 0}
            for f in findings:
                sev = f.get("extra", {}).get("severity", "INFO").upper()
                by_sev[sev] = by_sev.get(sev, 0) + 1

            steps.append(
                f"✓ Findings: ERROR={by_sev['ERROR']} WARNING={by_sev['WARNING']}"
                f" INFO={by_sev['INFO']}  Łącznie={len(findings)}"
            )
            if errors:
                steps.append(f"  Semgrep parse errors: {len(errors)}")

            # Określ exploited/severity
            for sev_key in ("ERROR", "WARNING"):
                if by_sev[sev_key] > 0:
                    result.exploited = True
                    result.severity = self._SEV_MAP[sev_key]
                    break

            # Top 10 najpoważniejszych findings
            top_findings = [
                {
                    "rule_id": f.get("check_id", ""),
                    "severity": f.get("extra", {}).get("severity", ""),
                    "message": f.get("extra", {}).get("message", "")[:150],
                    "path": f.get("path", "").replace(app_repo, ""),
                    "line": f.get("start", {}).get("line", 0),
                }
                for f in findings
                if f.get("extra", {}).get("severity", "").upper() == "ERROR"
            ][:10]

            result.evidence = {
                "semgrep_version": data.get("version", "unknown"),
                "findings_count": len(findings),
                "findings_by_severity": by_sev,
                "parse_errors": len(errors),
                "top_error_findings": top_findings,
            }

        except subprocess.TimeoutExpired:
            result.error = "Semgrep timeout (600s)"
        except FileNotFoundError:
            result.error = "semgrep nie znaleziony w PATH (czy jest zainstalowany?)"
        except Exception as e:
            result.error = str(e)

        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    def manual_steps(self) -> list[str]:
        return [
            "# === SAST: Semgrep (manual) ===",
            f"# Variant: {self.variant}",
            "",
            "semgrep scan . --config=auto --json \\",
            "  --exclude node_modules --exclude .next \\",
            "  | jq '.results[] | select(.extra.severity == \"ERROR\") | {rule: .check_id, file: .path, line: .start.line, msg: .extra.message}'",
        ]
