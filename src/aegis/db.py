"""SQLite persistence layer (standard library ``sqlite3``)."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.domain import (
    Alert,
    AlertType,
    Device,
    DeviceStatus,
    Evidence,
    Observation,
    ServiceRecord,
    Severity,
    Source,
    now,
)

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac               TEXT PRIMARY KEY,
    vendor            TEXT,
    mac_randomized    INTEGER NOT NULL DEFAULT 0,
    virtual_nic       TEXT,
    hostname          TEXT,
    category          TEXT NOT NULL DEFAULT 'unknown',
    confidence        REAL NOT NULL DEFAULT 0,
    evidence          TEXT NOT NULL DEFAULT '[]',
    status            TEXT NOT NULL DEFAULT 'new',
    category_override TEXT,
    owner             TEXT,
    notes             TEXT,
    critical          INTEGER NOT NULL DEFAULT 0,
    first_seen        REAL NOT NULL,
    last_seen         REAL NOT NULL,
    last_ip           TEXT,
    last_zone         TEXT,
    last_probed       REAL
);
CREATE INDEX IF NOT EXISTS idx_devices_zone ON devices(last_zone);

CREATE TABLE IF NOT EXISTS observations (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    mac    TEXT NOT NULL,
    ip     TEXT NOT NULL,
    zone   TEXT NOT NULL,
    vlan   INTEGER,
    source TEXT NOT NULL,
    ts     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_mac_ts ON observations(mac, ts);
CREATE INDEX IF NOT EXISTS idx_obs_ip_ts ON observations(zone, ip, ts);

CREATE TABLE IF NOT EXISTS services (
    mac        TEXT NOT NULL,
    kind       TEXT NOT NULL,
    name       TEXT NOT NULL,
    port       INTEGER NOT NULL DEFAULT 0,
    txt        TEXT NOT NULL DEFAULT '{}',
    hostname   TEXT,
    instance   TEXT,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    PRIMARY KEY (mac, kind, name, port)
);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    type         TEXT NOT NULL,
    severity     INTEGER NOT NULL,
    message      TEXT NOT NULL,
    mac          TEXT,
    zone         TEXT,
    details      TEXT NOT NULL DEFAULT '{}',
    fingerprint  TEXT NOT NULL,
    ts           REAL NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_fp ON alerts(fingerprint, ts);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS seg_runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    started    REAL NOT NULL,
    finished   REAL,
    total      INTEGER NOT NULL DEFAULT 0,
    violations INTEGER NOT NULL DEFAULT 0,
    inconclusive INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS seg_results (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id    INTEGER NOT NULL REFERENCES seg_runs(id) ON DELETE CASCADE,
    rule      TEXT NOT NULL,
    src_zone  TEXT NOT NULL,
    dst_ip    TEXT NOT NULL,
    dst_mac   TEXT,
    dst_label TEXT,
    protocol  TEXT NOT NULL,
    port      INTEGER,
    expected  TEXT NOT NULL,
    observed  TEXT NOT NULL,
    verdict   TEXT NOT NULL,
    violation INTEGER NOT NULL,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS idx_seg_results_run ON seg_results(run_id);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@dataclass(slots=True)
class SegRun:
    id: int
    started: float
    finished: float | None
    total: int
    violations: int
    inconclusive: int


@dataclass(slots=True)
class SegResult:
    rule: str
    src_zone: str
    dst_ip: str
    protocol: str  # "tcp" | "icmp"
    port: int | None
    expected: str  # "allow" | "deny"
    observed: str  # open | closed | filtered | unreachable | reply | timeout | error
    verdict: str  # reachable | blocked | inconclusive
    violation: bool
    dst_mac: str | None = None
    dst_label: str | None = None
    detail: str | None = None
    run_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "src_zone": self.src_zone,
            "dst_ip": self.dst_ip,
            "dst_mac": self.dst_mac,
            "dst_label": self.dst_label,
            "protocol": self.protocol,
            "port": self.port,
            "expected": self.expected,
            "observed": self.observed,
            "verdict": self.verdict,
            "violation": self.violation,
            "detail": self.detail,
        }


class Store:
    """Thread-safe wrapper around a single SQLite connection."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._migrate()

    # ------------------------------------------------------------------ infrastructure

    def _migrate(self) -> None:
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(
                f"database schema version {version} is newer than supported ({SCHEMA_VERSION})"
            )
        if version < 1:
            self._conn.executescript(_SCHEMA)
            self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def _query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, tuple(params)).fetchall())

    def _exec(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, tuple(params))

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ meta

    def get_meta(self, key: str) -> str | None:
        rows = self._query("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0]["value"] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self._exec(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def delete_meta(self, key: str) -> None:
        self._exec("DELETE FROM meta WHERE key = ?", (key,))

    # ------------------------------------------------------------------ devices

    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> Device:
        return Device(
            mac=row["mac"],
            vendor=row["vendor"],
            mac_randomized=bool(row["mac_randomized"]),
            virtual_nic=row["virtual_nic"],
            hostname=row["hostname"],
            category=row["category"],
            confidence=row["confidence"],
            evidence=[Evidence.from_dict(e) for e in json.loads(row["evidence"])],
            status=DeviceStatus(row["status"]),
            category_override=row["category_override"],
            owner=row["owner"],
            notes=row["notes"],
            critical=bool(row["critical"]),
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            last_ip=row["last_ip"],
            last_zone=row["last_zone"],
            last_probed=row["last_probed"],
        )

    def get_device(self, mac: str) -> Device | None:
        rows = self._query("SELECT * FROM devices WHERE mac = ?", (mac,))
        return self._row_to_device(rows[0]) if rows else None

    def save_device(self, device: Device) -> None:
        self._exec(
            """
            INSERT INTO devices (mac, vendor, mac_randomized, virtual_nic, hostname, category,
                confidence, evidence, status, category_override, owner, notes, critical,
                first_seen, last_seen, last_ip, last_zone, last_probed)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                vendor = excluded.vendor,
                mac_randomized = excluded.mac_randomized,
                virtual_nic = excluded.virtual_nic,
                hostname = excluded.hostname,
                category = excluded.category,
                confidence = excluded.confidence,
                evidence = excluded.evidence,
                status = excluded.status,
                category_override = excluded.category_override,
                owner = excluded.owner,
                notes = excluded.notes,
                critical = excluded.critical,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                last_ip = excluded.last_ip,
                last_zone = excluded.last_zone,
                last_probed = excluded.last_probed
            """,
            (
                device.mac,
                device.vendor,
                int(device.mac_randomized),
                device.virtual_nic,
                device.hostname,
                device.category,
                device.confidence,
                json.dumps([e.to_dict() for e in device.evidence]),
                device.status.value,
                device.category_override,
                device.owner,
                device.notes,
                int(device.critical),
                device.first_seen,
                device.last_seen,
                device.last_ip,
                device.last_zone,
                device.last_probed,
            ),
        )

    def list_devices(
        self,
        zone: str | None = None,
        status: DeviceStatus | None = None,
        seen_since: float | None = None,
    ) -> list[Device]:
        sql = "SELECT * FROM devices WHERE 1=1"
        params: list[Any] = []
        if zone is not None:
            sql += " AND last_zone = ?"
            params.append(zone)
        if status is not None:
            sql += " AND status = ?"
            params.append(status.value)
        if seen_since is not None:
            sql += " AND last_seen >= ?"
            params.append(seen_since)
        sql += " ORDER BY last_zone, last_ip"
        return [self._row_to_device(r) for r in self._query(sql, params)]

    def delete_device(self, mac: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM devices WHERE mac = ?", (mac,))
            conn.execute("DELETE FROM services WHERE mac = ?", (mac,))
            conn.execute("DELETE FROM observations WHERE mac = ?", (mac,))
            return cur.rowcount > 0

    # ------------------------------------------------------------------ observations

    def add_observation(self, obs: Observation) -> None:
        self._exec(
            "INSERT INTO observations(mac, ip, zone, vlan, source, ts) VALUES (?, ?, ?, ?, ?, ?)",
            (obs.mac, obs.ip, obs.zone, obs.vlan, obs.source.value, obs.ts),
        )

    def macs_for_ip(self, zone: str, ip: str, since: float) -> list[str]:
        rows = self._query(
            "SELECT DISTINCT mac FROM observations WHERE zone = ? AND ip = ? AND ts >= ?",
            (zone, ip, since),
        )
        return [r["mac"] for r in rows]

    def ips_for_mac(self, mac: str, since: float, zone: str | None = None) -> list[str]:
        sql = "SELECT DISTINCT ip FROM observations WHERE mac = ? AND ts >= ?"
        params: list[Any] = [mac, since]
        if zone is not None:
            sql += " AND zone = ?"
            params.append(zone)
        return [r["ip"] for r in self._query(sql, params)]

    def mac_for_ip(self, zone: str, ip: str) -> str | None:
        """Most recent MAC seen for ``ip`` in ``zone``."""
        rows = self._query(
            "SELECT mac FROM observations WHERE zone = ? AND ip = ? ORDER BY ts DESC LIMIT 1",
            (zone, ip),
        )
        return rows[0]["mac"] if rows else None

    def observations_for(self, mac: str, limit: int = 50) -> list[Observation]:
        rows = self._query(
            "SELECT * FROM observations WHERE mac = ? ORDER BY ts DESC LIMIT ?", (mac, limit)
        )
        return [
            Observation(
                mac=r["mac"], ip=r["ip"], zone=r["zone"], vlan=r["vlan"],
                source=Source(r["source"]), ts=r["ts"],
            )
            for r in rows
        ]

    def prune_observations(self, older_than: float) -> int:
        return self._exec("DELETE FROM observations WHERE ts < ?", (older_than,)).rowcount

    # ------------------------------------------------------------------ services

    def upsert_service(self, mac: str, svc: ServiceRecord, ts: float) -> None:
        self._exec(
            """
            INSERT INTO services(mac, kind, name, port, txt, hostname, instance, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac, kind, name, port) DO UPDATE SET
                txt = excluded.txt,
                hostname = COALESCE(excluded.hostname, services.hostname),
                instance = COALESCE(excluded.instance, services.instance),
                last_seen = excluded.last_seen
            """,
            (
                mac, svc.kind, svc.name, svc.port or 0, json.dumps(svc.txt), svc.hostname,
                svc.instance, ts, ts,
            ),
        )

    def remove_services(self, mac: str, kind: str, keep: Iterable[tuple[str, int]]) -> None:
        """Drop services of ``kind`` for ``mac`` that are not in ``keep`` (name, port)."""
        keep_set = {(n, p) for n, p in keep}
        for row in self._query("SELECT name, port FROM services WHERE mac = ? AND kind = ?", (mac, kind)):
            if (row["name"], row["port"]) not in keep_set:
                self._exec(
                    "DELETE FROM services WHERE mac = ? AND kind = ? AND name = ? AND port = ?",
                    (mac, kind, row["name"], row["port"]),
                )

    def services_for(self, mac: str) -> list[ServiceRecord]:
        rows = self._query(
            "SELECT * FROM services WHERE mac = ? ORDER BY kind, name, port", (mac,)
        )
        return [
            ServiceRecord(
                kind=r["kind"], name=r["name"], port=r["port"] or None,
                txt=json.loads(r["txt"]), hostname=r["hostname"], instance=r["instance"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------ alerts

    def add_alert(self, alert: Alert) -> int:
        cur = self._exec(
            """
            INSERT INTO alerts(type, severity, message, mac, zone, details, fingerprint, ts, acknowledged)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.type.value, int(alert.severity), alert.message, alert.mac, alert.zone,
                json.dumps(alert.details, default=str), alert.fingerprint, alert.ts,
                int(alert.acknowledged),
            ),
        )
        alert.id = int(cur.lastrowid or 0)
        return alert.id

    def last_alert_ts(self, fingerprint: str) -> float | None:
        rows = self._query(
            "SELECT MAX(ts) AS ts FROM alerts WHERE fingerprint = ?", (fingerprint,)
        )
        return rows[0]["ts"] if rows and rows[0]["ts"] is not None else None

    def list_alerts(
        self, unacknowledged_only: bool = False, limit: int = 100, mac: str | None = None
    ) -> list[Alert]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if unacknowledged_only:
            sql += " AND acknowledged = 0"
        if mac is not None:
            sql += " AND mac = ?"
            params.append(mac)
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        params.append(limit)
        return [
            Alert(
                id=r["id"], type=AlertType(r["type"]), severity=Severity(r["severity"]),
                message=r["message"], mac=r["mac"], zone=r["zone"],
                details=json.loads(r["details"]), fingerprint=r["fingerprint"], ts=r["ts"],
                acknowledged=bool(r["acknowledged"]),
            )
            for r in self._query(sql, params)
        ]

    def ack_alert(self, alert_id: int) -> bool:
        cur = self._exec("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
        return cur.rowcount > 0

    # ------------------------------------------------------------------ segmentation

    def create_seg_run(self, started: float) -> int:
        cur = self._exec("INSERT INTO seg_runs(started) VALUES (?)", (started,))
        return int(cur.lastrowid or 0)

    def add_seg_results(self, run_id: int, results: Iterable[SegResult]) -> None:
        with self.transaction() as conn:
            for r in results:
                conn.execute(
                    """
                    INSERT INTO seg_results(run_id, rule, src_zone, dst_ip, dst_mac, dst_label,
                        protocol, port, expected, observed, verdict, violation, detail)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, r.rule, r.src_zone, r.dst_ip, r.dst_mac, r.dst_label,
                        r.protocol, r.port, r.expected, r.observed, r.verdict,
                        int(r.violation), r.detail,
                    ),
                )

    def finish_seg_run(
        self, run_id: int, finished: float, total: int, violations: int, inconclusive: int
    ) -> None:
        self._exec(
            "UPDATE seg_runs SET finished = ?, total = ?, violations = ?, inconclusive = ? "
            "WHERE id = ?",
            (finished, total, violations, inconclusive, run_id),
        )

    def latest_seg_run(self) -> SegRun | None:
        rows = self._query(
            "SELECT * FROM seg_runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1"
        )
        if not rows:
            return None
        r = rows[0]
        return SegRun(
            id=r["id"], started=r["started"], finished=r["finished"], total=r["total"],
            violations=r["violations"], inconclusive=r["inconclusive"],
        )

    def seg_results(self, run_id: int) -> list[SegResult]:
        rows = self._query(
            "SELECT * FROM seg_results WHERE run_id = ? ORDER BY rule, src_zone, dst_ip, port",
            (run_id,),
        )
        return [
            SegResult(
                run_id=r["run_id"], rule=r["rule"], src_zone=r["src_zone"], dst_ip=r["dst_ip"],
                dst_mac=r["dst_mac"], dst_label=r["dst_label"], protocol=r["protocol"],
                port=r["port"], expected=r["expected"], observed=r["observed"],
                verdict=r["verdict"], violation=bool(r["violation"]), detail=r["detail"],
            )
            for r in rows
        ]

    def list_seg_runs(self, limit: int = 20) -> list[SegRun]:
        rows = self._query(
            "SELECT * FROM seg_runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [
            SegRun(
                id=r["id"],
                started=r["started"],
                finished=r["finished"],
                total=r["total"],
                violations=r["violations"],
                inconclusive=r["inconclusive"],
            )
            for r in rows
        ]

    def prune_seg_runs(self, older_than: float) -> int:
        return self._exec(
            "DELETE FROM seg_runs WHERE COALESCE(finished, started) < ?",
            (older_than,),
        ).rowcount

    def prune_alerts(self, older_than: float, *, acknowledged_only: bool = True) -> int:
        sql = "DELETE FROM alerts WHERE ts < ?"
        if acknowledged_only:
            sql += " AND acknowledged = 1"
        return self._exec(sql, (older_than,)).rowcount

    def prune_all(
        self, retention_days: int, *, now_ts: float | None = None
    ) -> dict[str, int]:
        if retention_days <= 0:
            return {"observations": 0, "seg_runs": 0, "alerts": 0}
        cutoff = (now() if now_ts is None else now_ts) - (retention_days * 86400.0)
        return {
            "observations": self.prune_observations(cutoff),
            "seg_runs": self.prune_seg_runs(cutoff),
            "alerts": self.prune_alerts(cutoff, acknowledged_only=True),
        }
