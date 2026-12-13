"""Download the IEEE OUI registries (requires Internet access)."""

from __future__ import annotations

import logging
import os
import tempfile
import urllib.request
from pathlib import Path

from aegis.enrichment.oui import IEEE_FILES, OuiDatabase

log = logging.getLogger(__name__)

IEEE_URLS: dict[str, str] = {
    "oui.csv": "https://standards-oui.ieee.org/oui/oui.csv",
    "mam.csv": "https://standards-oui.ieee.org/oui28/mam.csv",
    "oui36.csv": "https://standards-oui.ieee.org/oui36/oui36.csv",
}

USER_AGENT = "AegisSentinel-OUI-Updater/0.1"
MIN_ENTRIES = {"oui.csv": 10000, "mam.csv": 1000, "oui36.csv": 1000}


def update_oui(oui_dir: Path, timeout: float = 60.0) -> dict[str, int]:
    """Download every registry, validate it and atomically replace the local copy.

    Returns the number of entries per file. A file that fails validation is
    left untouched so a broken download never wipes a working database.
    """
    oui_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for name in IEEE_FILES:
        url = IEEE_URLS[name]
        log.info("downloading %s", url)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            payload = resp.read()
        text = payload.decode("utf-8", errors="replace")
        probe = OuiDatabase()
        count = probe.load_csv_text(text, url)
        if count < MIN_ENTRIES[name]:
            raise RuntimeError(f"{url}: only {count} entries parsed, refusing to replace {name}")
        fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=oui_dir)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
            os.replace(tmp, oui_dir / name)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        counts[name] = count
    return counts
