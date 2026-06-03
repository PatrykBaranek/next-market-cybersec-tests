"""HTTP klient z obsługą sesji NextMarket per wariant.

Ulepszona wersja: wielokrotne strategie logowania z fallbackiem,
lepsze logowanie diagnostyczne, próba Auth.js nawet dla baseline.
"""
from __future__ import annotations
import logging
import requests
from urllib.parse import urljoin

log = logging.getLogger(__name__)

# Domyślne konta zaseedowane w bazie testowej
TEST_USERS = {
    "user1": {"email": "jan@nextmarket.test", "password": "User123!"},
    "user2": {"email": "anna@nextmarket.test", "password": "User123!"},
    "admin": {"email": "admin@nextmarket.test", "password": "Admin123!"},
}


class AuthSession:
    """Wrapper na requests.Session z wieloma strategiami logowania."""

    def __init__(self, base_url: str, variant: str = "master"):
        self.base_url = base_url.rstrip("/")
        self.variant = variant
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "NextMarket-SecurityHarness/1.0",
        })
        self.csrf_token: str | None = None
        self.logged_in_as: str | None = None
        self._login_strategy_used: str = "none"

    def url(self, path: str) -> str:
        return urljoin(self.base_url + "/", path.lstrip("/"))

    @property
    def is_baseline(self) -> bool:
        return self.variant == "baseline"

    def get_csrf(self) -> str:
        """Pobierz CSRF token z Auth.js (/api/auth/csrf)."""
        try:
            r = self.session.get(self.url("/api/auth/csrf"), timeout=10)
            r.raise_for_status()
            data = r.json()
            self.csrf_token = data.get("csrfToken")
            return self.csrf_token or ""
        except Exception as e:
            log.debug(f"Nie udało się pobrać CSRF token: {e}")
            return ""

    def _diag(self, strategy_name: str, response) -> None:
        """Zaloguj diagnostykę odpowiedzi (widoczną w INFO)."""
        body_preview = response.text[:200].replace("\n", " ").replace("\r", "")
        log.warning(
            f"   [{strategy_name}] HTTP {response.status_code}  "
            f"cookies={list(response.cookies.keys())}  "
            f"body={body_preview}"
        )

    def _diag_error(self, strategy_name: str, error: Exception) -> None:
        log.warning(f"   [{strategy_name}] EXCEPTION: {error}")

    def login(self, user_key: str = "user1") -> bool:
        """Zaloguj — próbuje strategie w kolejności aż któraś zadziała."""
        user = TEST_USERS.get(user_key)
        if not user:
            raise ValueError(f"Unknown user: {user_key}")

        # Najpierw sprawdź czy app w ogóle odpowiada
        try:
            health = requests.get(self.url("/"), timeout=5)
            log.info(f"   📡 App health: GET / → HTTP {health.status_code} ({len(health.text)}B)")
        except Exception as e:
            log.warning(f"   📡 App NIE odpowiada: {e}")

        # Kolejność strategii:
        strategies = [
            ("baseline-json",     lambda: self._login_baseline_json(user, user_key)),
            ("baseline-form",     lambda: self._login_baseline_form(user, user_key)),
            ("authjs",            lambda: self._login_authjs(user, user_key)),
            ("authjs-no-csrf",    lambda: self._login_authjs_nocsrf(user, user_key)),
        ]

        tried = []
        for strategy_name, strategy_fn in strategies:
            # Najpierw sprawdź GETem czy endpoint istnieje (diagnostyka)
            if strategy_name.startswith("baseline"):
                self._diag_get(strategy_name, self.url("/api/login"))
            elif strategy_name.startswith("authjs"):
                self._diag_get(strategy_name, self.url("/api/auth/callback/credentials"))

            if strategy_name.startswith("baseline") and not self.is_baseline:
                continue

            tried.append(strategy_name)
            try:
                if strategy_fn():
                    self._login_strategy_used = strategy_name
                    log.info(f"   ✓ Zalogowano jako {user['email']} ({strategy_name})")
                    self.logged_in_as = user_key
                    return True
            except Exception as e:
                self._diag_error(strategy_name, e)
                continue

        log.warning(f"   ✗ Nie zalogowano [{self.variant}]: wypróbowano {', '.join(tried)}")
        return False

    def _diag_get(self, strategy_name: str, url: str) -> None:
        """Sprawdź GETem czy endpoint istnieje (tylko diagnostyka)."""
        try:
            r = self.session.get(url, timeout=5)
            log.warning(f"   [DIAG] GET {url} → HTTP {r.status_code} ({len(r.text)}B)")
        except Exception as e:
            log.warning(f"   [DIAG] GET {url} → EXCEPTION: {e}")

    # ── Strategie logowania ──────────────────────────────────

    def _login_baseline_json(self, user: dict, user_key: str) -> bool:
        """Strategia 1: JSON POST do /api/login."""
        r = self.session.post(
            self.url("/api/login"),
            json={"email": user["email"], "password": user["password"]},
            timeout=15,
        )
        body_preview = r.text[:200].replace("\n", " ").replace("\r", "")
        log.warning(f"   [baseline-json] POST /api/login → HTTP {r.status_code}  "
                     f"cookies={list(r.cookies.keys())}  body={body_preview}")
        if r.status_code == 200 and "nm_session" in self.session.cookies:
            return True
        return False

    def _login_baseline_form(self, user: dict, user_key: str) -> bool:
        """Strategia 2: form-urlencoded POST do /api/login."""
        r = self.session.post(
            self.url("/api/login"),
            data={"email": user["email"], "password": user["password"]},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=15,
        )
        body_preview = r.text[:200].replace("\n", " ").replace("\r", "")
        log.warning(f"   [baseline-form] POST /api/login → HTTP {r.status_code}  "
                     f"cookies={list(r.cookies.keys())}  body={body_preview}")
        if r.status_code == 200 and "nm_session" in self.session.cookies:
            return True
        return False

    def _login_authjs(self, user: dict, user_key: str) -> bool:
        """Strategia 3: Auth.js credentials callback z CSRF."""
        csrf = self.get_csrf()
        r = self.session.post(
            self.url("/api/auth/callback/credentials"),
            data={
                "email": user["email"],
                "password": user["password"],
                "csrfToken": csrf or "",
                "callbackUrl": self.url("/"),
                "json": "true",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            allow_redirects=True,  # follow all redirects so session cookies are captured
            timeout=15,
        )
        body_preview = r.text[:200].replace("\n", " ").replace("\r", "")
        log.warning(f"   [authjs] POST /api/auth/callback/credentials → HTTP {r.status_code}  "
                     f"body={body_preview}")
        return self._verify_authjs_session()

    def _login_authjs_nocsrf(self, user: dict, user_key: str) -> bool:
        """Strategia 4: Auth.js bez CSRF (fallback)."""
        r = self.session.post(
            self.url("/api/auth/callback/credentials"),
            data={
                "email": user["email"],
                "password": user["password"],
                "callbackUrl": self.url("/"),
                "json": "true",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            allow_redirects=True,
            timeout=15,
        )
        body_preview = r.text[:200].replace("\n", " ").replace("\r", "")
        log.warning(f"   [authjs-no-csrf] POST /api/auth/callback/credentials → HTTP {r.status_code}  "
                     f"body={body_preview}")
        return self._verify_authjs_session()

    def _verify_authjs_session(self) -> bool:
        """Weryfikuje czy sesja Auth.js jest aktywna przez /api/auth/session."""
        try:
            r = self.session.get(self.url("/api/auth/session"), timeout=10)
            if r.status_code != 200:
                log.warning(f"   [authjs-verify] /api/auth/session → HTTP {r.status_code}")
                return False
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            has_user = bool(data.get("user"))
            log.warning(f"   [authjs-verify] session user={data.get('user', {}).get('email', 'none')}")
            return has_user
        except Exception as e:
            log.warning(f"   [authjs-verify] exception: {e}")
            return False

    def logout(self) -> None:
        """Wyczyść sesję."""
        try:
            if self.is_baseline:
                self.session.post(self.url("/api/logout"), timeout=5)
            else:
                self.session.post(self.url("/api/auth/signout"), timeout=5)
        except Exception:
            pass
        self.session.cookies.clear()
        self.logged_in_as = None

    def is_authenticated(self) -> bool:
        """Sprawdź czy bieżąca sesja jest uwierzytelniona."""
        if self.is_baseline:
            return bool(self.session.cookies.get("nm_session"))

        try:
            r = self.session.get(self.url("/api/auth/session"), timeout=10)
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            return bool(data.get("user"))
        except Exception:
            return False

    def get_session_cookie(self) -> dict[str, str]:
        """Zwróć cookie sesyjne do użycia w surowych żądaniach."""
        return {
            c.name: c.value
            for c in self.session.cookies
            if "session-token" in c.name or "csrf" in c.name.lower() or c.name == "nm_session"
        }

    def current_user_id(self) -> str | None:
        """Zwróć id zalogowanego użytkownika, gdy da się je odczytać bezpiecznie."""
        if self.is_baseline:
            return self.session.cookies.get("nm_session")

        try:
            r = self.session.get(self.url("/api/auth/session"), timeout=10)
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            return data.get("user", {}).get("id")
        except Exception:
            return None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.logout()
