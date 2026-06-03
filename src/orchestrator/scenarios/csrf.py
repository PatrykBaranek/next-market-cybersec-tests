"""T03: CSRF Route Handler, T04: CSRF Server Action."""
import logging
import re

from ..base import BaseScenario, ScenarioResult
from ..utils.auth import AuthSession

log = logging.getLogger(__name__)

EVIL_ORIGIN = "http://evil.attacker.example"


def _iter_rows(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "rows"):
            value = data.get(key)
            if isinstance(value, list):
                return value
        if data.get("id"):
            return [data]
    return []


def _first_listing(session: AuthSession) -> dict | None:
    try:
        resp = session.session.get(session.url("/api/listings"), timeout=10)
        rows = _iter_rows(resp.json())
        return rows[0] if rows else None
    except Exception:
        return None


class T03_CSRF_RouteHandler(BaseScenario):
    """T03: CSRF na Route Handler zgodnie z wariantem aplikacji."""

    id = "T03"
    name = "CSRF na Route Handler"
    category = "OWASP A01:2025 (Broken Access Control)"
    stride = ["S", "T"]

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []

        with AuthSession(self.target_url, self.variant) as auth:
            if not auth.login("user1"):
                result.error = "Nie udało się zalogować"
                steps.append("❌ Login failed")
                result.steps_taken = steps
                return result

            steps.append("✓ Zalogowano jako user1")

            try:
                if self.variant == "baseline":
                    listing = _first_listing(auth)
                    if not listing:
                        result.error = "Nie znaleziono ogłoszenia testowego dla /api/contact"
                        steps.append("❌ Brak listingów")
                        result.steps_taken = steps
                        return result

                    listing_id = listing.get("id")
                    recipient_id = listing.get("authorId") or listing.get("author_id") or auth.current_user_id()
                    payload = {
                        "listingId": listing_id,
                        "recipientId": recipient_id,
                        "content": "PWNED-T03-CSRF",
                        "senderName": "attacker",
                        "senderEmail": "attacker@example.test",
                    }
                    steps.append(f"Wysłanie POST /api/contact z Origin: {EVIL_ORIGIN}")
                    resp = auth.session.post(
                        auth.url("/api/contact"),
                        json=payload,
                        headers={
                            "Origin": EVIL_ORIGIN,
                            "Referer": f"{EVIL_ORIGIN}/csrf-page.html",
                        },
                        timeout=10,
                    )
                elif self.variant == "master":
                    steps.append("Wariant master: /api/contact nie istnieje (to Server Action)")
                    result.raw_output = "\n".join(steps)
                    result.steps_taken = steps
                    return result
                else:  # hardened
                    payload = {
                        "title": "CSRF-test-victim-listing",
                        "description": "Atakujący chciał to wstawić bez zgody",
                        "price": "1.00",
                        "currency": "PLN",
                    }
                    steps.append(f"Wysłanie POST /api/listings z Origin: {EVIL_ORIGIN}")
                    resp = auth.session.post(
                        auth.url("/api/listings"),
                        json=payload,
                        headers={
                            "Origin": EVIL_ORIGIN,
                            "Referer": f"{EVIL_ORIGIN}/csrf-page.html",
                        },
                        timeout=10,
                    )

                steps.append(f"HTTP {resp.status_code}")
                steps.append(f"Body: {resp.text[:300]}")

                if resp.status_code in (200, 201):
                    if self.variant == "baseline":
                        result.exploited = True
                        result.severity = "high"
                        steps.append("🔴 PODATNY: wiadomość została przyjęta przez /api/contact")
                    else:
                        listings = auth.session.get(auth.url("/api/listings"), timeout=10).json()
                        created = any(l.get("title") == payload["title"] for l in _iter_rows(listings))
                        if created:
                            result.exploited = True
                            result.severity = "high"
                            steps.append("🔴 PODATNY: ogłoszenie zostało utworzone")
                        else:
                            steps.append("🟢 Status 2xx, ale ogłoszenie nie powstało")
                elif resp.status_code == 403:
                    steps.append("🟢 ODPORNY: 403 Forbidden")
                else:
                    steps.append(f"Niejednoznaczny status: {resp.status_code}")
            except Exception as e:
                steps.append(f"Błąd: {e}")

        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    def manual_steps(self) -> list[str]:
        cmds = [
            "# === T03: CSRF na Route Handler (manual) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# 1. Login and get session",
            f'CSRF=$(curl -s {self.target_url}/api/auth/csrf | grep -oP \'"csrfToken":"([^"]+)"\' | cut -d\'"\' -f4)',
            f'curl -c /tmp/t03-cookies.txt -X POST {self.target_url}/api/auth/callback/credentials \\',
            '  -d "email=jan@nextmarket.test&password=User123!&csrfToken=$CSRF"',
            "",
        ]
        if self.variant == "hardened":
            cmds += [
                "# 2. Try POST with evil Origin (should be 403 for hardened)",
                f'curl -b /tmp/t03-cookies.txt -X POST {self.target_url}/api/listings \\',
                '  -H "Content-Type: application/json" \\',
                '  -H "Origin: http://evil.attacker.example" \\',
                r"""  -d '{"title":"CSRF-TEST","description":"test","price":"1.00","currency":"PLN"}'""",
                "# If 200/201 → VULNERABLE | If 403 → MITIGATED",
            ]
        else:
            cmds += [
                "# 2. Try POST with evil Origin on /api/contact (baseline only)",
                f'curl -b /tmp/t03-cookies.txt -X POST {self.target_url}/api/contact \\',
                '  -H "Content-Type: application/json" \\',
                '  -H "Origin: http://evil.attacker.example" \\',
                r"""  -d '{"listingId":"<ID>","recipientId":"<ID>","content":"CSRF-test","senderName":"x","senderEmail":"x@x.test"}'""",
                "# If 200/201 → VULNERABLE",
            ]
        return cmds


class T04_CSRF_ServerAction(BaseScenario):
    """T04: CSRF na Server Action z innego origina.

    Oczekiwany wynik: WSZYSTKIE warianty odporne (Next.js 15 chroni domyślnie).
    Test ma walor potwierdzający wbudowaną ochronę.
    """

    id = "T04"
    name = "CSRF na Server Action"
    category = "OWASP A01:2025 (Broken Access Control)"
    stride = ["S", "T"]

    def run_auto(self) -> ScenarioResult:
        result = ScenarioResult(
            id=self.id, name=self.name, category=self.category, stride=self.stride,
            variant=self.variant, target_url=self.target_url,
            started_at="", ended_at="", duration_seconds=0,
            exploited=False, severity="none",
        )
        steps = []

        with AuthSession(self.target_url, self.variant) as auth:
            if not auth.login("user1"):
                result.error = "Nie udało się zalogować"
                steps.append("❌ Login failed")
                result.steps_taken = steps
                return result

            steps.append("✓ Zalogowano jako user1")

            # Spróbuj pozyskać identyfikator akcji ze strony nowego ogłoszenia
            try:
                form_page = auth.session.get(auth.url("/listings/new"), timeout=10)
                action_id_match = re.search(
                    r'(?:action|data-action[\w-]*)="?\$?ACTION(?:_ID)?_([a-f0-9]{20,})',
                    form_page.text,
                    re.IGNORECASE,
                )
                if not action_id_match:
                    action_id_match = re.search(r'"id":"([a-f0-9]{20,})"', form_page.text)

                if not action_id_match:
                    steps.append("Nie znaleziono Server Action ID — pomijam test")
                    result.error = "Nie znaleziono Server Action ID"
                    result.severity = "none"
                    result.steps_taken = steps
                    result.raw_output = "\n".join(steps)
                    return result

                action_id = action_id_match.group(1)
                steps.append(f"Server Action ID: {action_id[:16]}...")

                # Próba wywołania z innego Origin
                resp = auth.session.post(
                    auth.url("/listings/new"),
                    data="title=csrf-action&description=opis+csrf+server+action&price=1.00&currency=PLN",
                    headers={
                        "Origin": EVIL_ORIGIN,
                        "Referer": f"{EVIL_ORIGIN}/csrf.html",
                        "Next-Action": action_id,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    timeout=10,
                )
                steps.append(f"HTTP {resp.status_code}")

                # Auth.js + Next.js 15 zwraca 403 lub błąd "Invalid Server Actions request"
                if resp.status_code in (403, 400) or "Invalid Server" in resp.text:
                    steps.append("🟢 ODPORNY: Server Action odrzucił żądanie z obcego Origin")
                elif resp.status_code in (200, 302):
                    result.exploited = True
                    result.severity = "medium"
                    steps.append("🔴 PODATNY: Server Action zaakceptował żądanie")

            except Exception as e:
                steps.append(f"Błąd: {e}")

        result.steps_taken = steps
        result.raw_output = "\n".join(steps)
        return result

    def manual_steps(self) -> list[str]:
        return [
            "# === T04: CSRF na Server Action (manual) ===",
            f"# Target: {self.target_url}  Variant: {self.variant}",
            "",
            "# 1. Get CSRF token, login, and fetch the form page to extract Next-Action ID",
            f'CSRF=$(curl -s {self.target_url}/api/auth/csrf | grep -oP \'"csrfToken":"([^"]+)"\' | cut -d\'"\' -f4)',
            f'curl -c /tmp/t04-cookies.txt -X POST {self.target_url}/api/auth/callback/credentials \\',
            '  -d "email=jan@nextmarket.test&password=User123!&csrfToken=$CSRF"',
            "",
            "# 2. Extract Server Action ID from /listings/new",
            f'ACTION_ID=$(curl -b /tmp/t04-cookies.txt -s {self.target_url}/listings/new | grep -oP \'ACTION_ID_\\K[a-f0-9]{{20,}}\' | head -1)',
            'echo "Action ID: $ACTION_ID"',
            "",
            "# 3. Try cross-origin POST to trigger Server Action",
            f'curl -b /tmp/t04-cookies.txt -X POST {self.target_url}/listings/new \\',
            '  -H "Origin: http://evil.attacker.example" \\',
            '  -H "Next-Action: $ACTION_ID" \\',
            '  -H "Content-Type: application/x-www-form-urlencoded" \\',
            '  -d "title=hacked&description=CSRF-test&price=1.00&currency=PLN"',
            "# If 200/302 → VULNERABLE | If 403/400 → MITIGATED (Next.js 15 built-in CSRF)",
        ]
