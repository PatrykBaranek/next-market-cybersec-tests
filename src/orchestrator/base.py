"""Base class for all test scenarios with dual-mode (auto/manual) support."""
from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, asdict, field
from datetime import datetime
from pathlib import Path
import json
import logging
import time
from typing import Any

log = logging.getLogger(__name__)


@dataclass
class ScenarioResult:
    """Standaryzowany wynik scenariusza testowego.

    Kluczowa zmiana semantyczna: `exploited=True` oznacza,
    że atak się powiódł (aplikacja jest podatna). Dawniej: `success`.
    """
    id: str                          # T01, T02, ..., T12
    name: str                        # "Stored XSS"
    category: str                    # "OWASP A05:2025 (Injection)"
    stride: list[str]                # ["T", "I"]
    variant: str                     # "baseline" | "master" | "hardened"
    target_url: str
    started_at: str = ""
    ended_at: str = ""
    duration_seconds: float = 0
    exploited: bool = False           # True = atak się powiódł = aplikacja podatna
    severity: str = "none"           # "critical" | "high" | "medium" | "low" | "none"
    evidence: dict[str, Any] = field(default_factory=dict)
    steps_taken: list[str] = field(default_factory=list)      # audit trail
    manual_commands: list[str] = field(default_factory=list)  # curl/bash steps
    raw_output: str = ""
    error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    def save(self, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / f"{self.id}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
        return path

    def save_manual_script(self, output_dir: Path) -> Path | None:
        """Zapisz manual_commands jako skrypt bash."""
        if not self.manual_commands:
            return None
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / f"{self.id}_manual.sh"
        content = "#!/usr/bin/env bash\n"
        content += f"# Manual reproduction steps for {self.id}: {self.name}\n"
        content += f"# Target: {self.target_url}  Variant: {self.variant}\n"
        content += f"# Generated: {datetime.utcnow().isoformat()}\n"
        content += "set -euo pipefail\n\n"
        content += "\n".join(self.manual_commands)
        content += "\n"
        path.write_text(content)
        path.chmod(0o755)
        return path


class BaseScenario(ABC):
    """Klasa bazowa dla wszystkich scenariuszy T01-T12.

    Każdy scenariusz ma dwie ścieżki:
    - `run_auto()` — automatyczny test Pythonem (requests/subprocess)
    - `manual_steps()` — opcjonalne komendy curl/bash do ręcznej reprodukcji

    Nadal można używać `run()` (które wywołuje `run_auto()`),
    aby zachować kompatybilność wsteczną.
    """

    id: str = ""
    name: str = ""
    category: str = ""
    stride: list[str] = []

    def __init__(self, target_url: str, variant: str, config: dict | None = None):
        self.target_url = target_url
        self.variant = variant
        self.config = config or {}

    @abstractmethod
    def run_auto(self) -> ScenarioResult:
        """Wykonaj automatyczny test. Musi zwrócić ScenarioResult."""

    def manual_steps(self) -> list[str]:
        """Opcjonalne: list komend bash/curl do ręcznej reprodukcji.

        Domyślnie pusta lista — przesłoń w podklasie jeśli chcesz
        generować skrypt bash dla ręcznego testowania.
        """
        return []

    def run(self) -> ScenarioResult:
        """Legacy alias — wywołuje run_auto() dla kompatybilności."""
        return self.run_auto()

    def execute(self, mode: str = "auto") -> ScenarioResult:
        """Zewnętrzny entry point z obsługą błędów i timingiem.

        Args:
            mode: "auto" — wykonaj automatyczny test
                  "manual" — zwróć tylko kroki ręczne (bez testu)
                  "both" — wykonaj test + dołącz kroki ręczne
        """
        started = datetime.utcnow()
        start_time = time.time()

        log.info(f"▶  Uruchamianie {self.id}: {self.name} [{self.variant}] mode={mode}")

        if mode == "manual":
            # Tryb manualny: generujemy tylko komendy, nie wykonujemy testu
            result = ScenarioResult(
                id=self.id, name=self.name, category=self.category,
                stride=self.stride, variant=self.variant,
                target_url=self.target_url,
                started_at=started.isoformat(),
                ended_at=datetime.utcnow().isoformat(),
                duration_seconds=0,
                exploited=False, severity="none",
                steps_taken=["Manual mode — test not executed"],
                manual_commands=self.manual_steps(),
            )
            log.info(f"   📜 Tryb manualny: {len(result.manual_commands)} komend")
            return result

        try:
            result = self.run_auto()
            result.id = self.id
            result.name = self.name
            result.category = self.category
            result.stride = self.stride
            result.variant = self.variant
            result.target_url = self.target_url
            result.started_at = started.isoformat()
            result.ended_at = datetime.utcnow().isoformat()
            result.duration_seconds = time.time() - start_time

            # Jeśli tryb "both", dołącz kroki manualne
            if mode == "both":
                result.manual_commands = self.manual_steps()

            status = "🔴 PODATNY" if result.exploited else "🟢 ODPORNY"
            log.info(f"   {status}  [{self.id}] severity={result.severity} czas={result.duration_seconds:.1f}s")
            return result
        except Exception as e:
            log.exception(f"   ❌ Błąd w {self.id}")
            return ScenarioResult(
                id=self.id, name=self.name, category=self.category,
                stride=self.stride, variant=self.variant,
                target_url=self.target_url,
                started_at=started.isoformat(),
                ended_at=datetime.utcnow().isoformat(),
                duration_seconds=time.time() - start_time,
                exploited=False, severity="none",
                error=str(e),
            )
