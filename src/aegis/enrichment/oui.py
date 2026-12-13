"""IEEE OUI (MA-L / MA-M / MA-S) vendor database with longest-prefix lookup."""

from __future__ import annotations

import csv
import io
import logging
from importlib import resources
from pathlib import Path

from aegis.enrichment.mac import normalize_mac

log = logging.getLogger(__name__)

#: File names used by the IEEE registry, mapped to their prefix length in bits.
IEEE_FILES: dict[str, int] = {
    "oui.csv": 24,  # MA-L
    "mam.csv": 28,  # MA-M
    "oui36.csv": 36,  # MA-S
}

_HEX_DIGITS_TO_BITS = {6: 24, 7: 28, 9: 36}


class OuiDatabase:
    """In-memory vendor registry.

    Lookups try the most specific registry first (36 bits, then 28, then 24),
    because MA-M and MA-S blocks are carved out of IEEE-owned MA-L blocks.
    """

    def __init__(self) -> None:
        self._tables: dict[int, dict[str, str]] = {36: {}, 28: {}, 24: {}}
        self.sources: list[str] = []

    def __len__(self) -> int:
        return sum(len(t) for t in self._tables.values())

    def add(self, assignment_hex: str, organization: str) -> None:
        hex_digits = assignment_hex.strip().lower().replace(":", "").replace("-", "")
        bits = _HEX_DIGITS_TO_BITS.get(len(hex_digits))
        if bits is None:
            raise ValueError(f"invalid OUI assignment {assignment_hex!r}")
        int(hex_digits, 16)  # validate
        self._tables[bits][hex_digits] = " ".join(organization.split())

    def load_csv_text(self, text: str, source: str = "<text>") -> int:
        """Load the IEEE CSV format: ``Registry,Assignment,Organization Name,...``."""
        count = 0
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            if len(row) < 3 or row[0].strip().lower() == "registry":
                continue
            try:
                self.add(row[1], row[2])
            except ValueError:
                log.debug("skipping malformed OUI row in %s: %r", source, row)
                continue
            count += 1
        self.sources.append(source)
        return count

    def load_file(self, path: Path) -> int:
        return self.load_csv_text(path.read_text(encoding="utf-8", errors="replace"), str(path))

    def lookup(self, mac: str) -> str | None:
        hex_mac = normalize_mac(mac).replace(":", "")
        for bits in (36, 28, 24):
            org = self._tables[bits].get(hex_mac[: bits // 4])
            if org:
                return org
        return None

    @classmethod
    def load(cls, oui_dir: Path | None = None) -> OuiDatabase:
        """Load the full IEEE registry from ``oui_dir`` if present, else the bundled seed."""
        db = cls()
        loaded_full = False
        if oui_dir is not None and oui_dir.is_dir():
            for name in IEEE_FILES:
                path = oui_dir / name
                if path.is_file():
                    db.load_file(path)
                    loaded_full = True
        if not loaded_full:
            seed = resources.files("aegis.data").joinpath("oui_seed.csv")
            db.load_csv_text(seed.read_text(encoding="utf-8"), "bundled seed")
            log.info(
                "using the bundled OUI seed (%d entries); run 'aegis oui update' for the full "
                "IEEE registry",
                len(db),
            )
        return db
