from __future__ import annotations

import json
import os
import sqlite3
from typing import Dict, List, Sequence

from ..types import IOCResult, NormalizedObservation
from ..utils import utc_now_iso


class Storage:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    input_text TEXT NOT NULL,
                    overall_risk REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ioc_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    ioc_value TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    source_aggregated_risk REAL NOT NULL,
                    heuristic_risk REAL NOT NULL,
                    final_risk REAL NOT NULL,
                    explanation_json TEXT NOT NULL,
                    FOREIGN KEY(run_id) REFERENCES runs(id)
                );

                CREATE TABLE IF NOT EXISTS observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    ioc_value TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    normalized_score REAL NOT NULL,
                    weight REAL NOT NULL,
                    raw_json TEXT NOT NULL,
                    FOREIGN KEY(run_id) REFERENCES runs(id)
                );

                CREATE TABLE IF NOT EXISTS source_confidence_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    old_confidence REAL NOT NULL,
                    agreement_ratio REAL NOT NULL,
                    new_confidence REAL NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS source_confidence_current (
                    source TEXT PRIMARY KEY,
                    confidence REAL NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def get_source_confidence_map(self) -> Dict[str, float]:
        with self._connect() as conn:
            rows = conn.execute("SELECT source, confidence FROM source_confidence_current").fetchall()
        return {row["source"]: float(row["confidence"]) for row in rows}

    def save_run(
        self,
        *,
        input_text: str,
        overall_risk: float,
        ioc_results: Sequence[IOCResult],
    ) -> int:
        now = utc_now_iso()
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO runs(created_at, input_text, overall_risk) VALUES(?, ?, ?)",
                (now, input_text, overall_risk),
            )
            run_id = int(cursor.lastrowid)

            for result in ioc_results:
                conn.execute(
                    """
                    INSERT INTO ioc_results(
                        run_id, ioc_value, ioc_type, source_aggregated_risk,
                        heuristic_risk, final_risk, explanation_json
                    ) VALUES(?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        result["value"],
                        result["type"],
                        result["source_aggregated_risk"],
                        result["heuristic_risk"],
                        result["final_risk"],
                        json.dumps(result["explanation"], ensure_ascii=False),
                    ),
                )

                for observation in result["normalized_observations"]:
                    self._insert_observation(conn, run_id, result["value"], result["type"], observation)

        return run_id

    def _insert_observation(
        self,
        conn: sqlite3.Connection,
        run_id: int,
        ioc_value: str,
        ioc_type: str,
        observation: NormalizedObservation,
    ) -> None:
        conn.execute(
            """
            INSERT INTO observations(
                run_id, ioc_value, ioc_type, source, score, confidence,
                normalized_score, weight, raw_json
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                ioc_value,
                ioc_type,
                observation["source"],
                observation["score"],
                observation["confidence"],
                observation["normalized_score"],
                observation["weight"],
                json.dumps(observation["raw_data"], ensure_ascii=False),
            ),
        )

    def save_confidence_updates(self, updates: Dict[str, Dict[str, float]]) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            for source, payload in updates.items():
                conn.execute(
                    """
                    INSERT INTO source_confidence_history(
                        source, old_confidence, agreement_ratio, new_confidence, updated_at
                    ) VALUES(?, ?, ?, ?, ?)
                    """,
                    (
                        source,
                        payload["old_confidence"],
                        payload["agreement_ratio"],
                        payload["new_confidence"],
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO source_confidence_current(source, confidence, updated_at)
                    VALUES(?, ?, ?)
                    ON CONFLICT(source) DO UPDATE SET
                        confidence = excluded.confidence,
                        updated_at = excluded.updated_at
                    """,
                    (source, payload["new_confidence"], now),
                )

    def get_overview_metrics(self) -> Dict[str, float | int | None]:
        with self._connect() as conn:
            runs_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_runs,
                    AVG(overall_risk) AS avg_overall_risk,
                    MAX(created_at) AS last_run_at
                FROM runs
                """
            ).fetchone()

            ioc_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_iocs,
                    AVG(final_risk) AS avg_ioc_risk,
                    SUM(CASE WHEN final_risk >= 0.7 THEN 1 ELSE 0 END) AS high_risk_iocs
                FROM ioc_results
                """
            ).fetchone()

            obs_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_observations,
                    COUNT(DISTINCT source) AS unique_sources
                FROM observations
                """
            ).fetchone()

            source_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS tracked_sources,
                    AVG(confidence) AS avg_source_confidence
                FROM source_confidence_current
                """
            ).fetchone()

        return {
            "total_runs": int(runs_row["total_runs"] or 0),
            "avg_overall_risk": float(runs_row["avg_overall_risk"]) if runs_row["avg_overall_risk"] is not None else None,
            "last_run_at": runs_row["last_run_at"],
            "total_iocs": int(ioc_row["total_iocs"] or 0),
            "avg_ioc_risk": float(ioc_row["avg_ioc_risk"]) if ioc_row["avg_ioc_risk"] is not None else None,
            "high_risk_iocs": int(ioc_row["high_risk_iocs"] or 0),
            "total_observations": int(obs_row["total_observations"] or 0),
            "unique_sources": int(obs_row["unique_sources"] or 0),
            "tracked_sources": int(source_row["tracked_sources"] or 0),
            "avg_source_confidence": float(source_row["avg_source_confidence"]) if source_row["avg_source_confidence"] is not None else None,
        }

    def list_recent_runs(self, limit: int = 20) -> List[Dict[str, object]]:
        safe_limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    r.id,
                    r.created_at,
                    r.input_text,
                    r.overall_risk,
                    COUNT(i.id) AS ioc_count,
                    SUM(CASE WHEN i.final_risk >= 0.7 THEN 1 ELSE 0 END) AS high_risk_iocs
                FROM runs r
                LEFT JOIN ioc_results i ON i.run_id = r.id
                GROUP BY r.id
                ORDER BY r.id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        return [
            {
                "run_id": int(row["id"]),
                "created_at": row["created_at"],
                "input_text": row["input_text"],
                "overall_risk": float(row["overall_risk"]),
                "ioc_count": int(row["ioc_count"] or 0),
                "high_risk_iocs": int(row["high_risk_iocs"] or 0),
            }
            for row in rows
        ]

    def get_run_detail(self, run_id: int) -> Dict[str, object] | None:
        with self._connect() as conn:
            run_row = conn.execute(
                """
                SELECT id, created_at, input_text, overall_risk
                FROM runs
                WHERE id = ?
                """,
                (int(run_id),),
            ).fetchone()

            if run_row is None:
                return None

            ioc_rows = conn.execute(
                """
                SELECT
                    id,
                    ioc_value,
                    ioc_type,
                    source_aggregated_risk,
                    heuristic_risk,
                    final_risk,
                    explanation_json
                FROM ioc_results
                WHERE run_id = ?
                ORDER BY id ASC
                """,
                (int(run_id),),
            ).fetchall()

        ioc_results: List[Dict[str, object]] = []
        for row in ioc_rows:
            explanation = {}
            try:
                explanation = json.loads(row["explanation_json"]) if row["explanation_json"] else {}
            except Exception:
                explanation = {}
            ioc_results.append(
                {
                    "ioc_result_id": int(row["id"]),
                    "value": row["ioc_value"],
                    "type": row["ioc_type"],
                    "source_aggregated_risk": float(row["source_aggregated_risk"]),
                    "heuristic_risk": float(row["heuristic_risk"]),
                    "final_risk": float(row["final_risk"]),
                    "explanation": explanation,
                }
            )

        return {
            "run_id": int(run_row["id"]),
            "created_at": run_row["created_at"],
            "input_text": run_row["input_text"],
            "overall_risk": float(run_row["overall_risk"]),
            "ioc_results": ioc_results,
        }

    def list_source_confidence(self) -> List[Dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    c.source,
                    c.confidence,
                    c.updated_at,
                    h.old_confidence,
                    h.agreement_ratio,
                    h.new_confidence
                FROM source_confidence_current c
                LEFT JOIN source_confidence_history h
                  ON h.id = (
                      SELECT h2.id
                      FROM source_confidence_history h2
                      WHERE h2.source = c.source
                      ORDER BY h2.id DESC
                      LIMIT 1
                  )
                ORDER BY c.source ASC
                """
            ).fetchall()

        result: List[Dict[str, object]] = []
        for row in rows:
            result.append(
                {
                    "source": row["source"],
                    "confidence": float(row["confidence"]),
                    "updated_at": row["updated_at"],
                    "last_update": {
                        "old_confidence": float(row["old_confidence"]) if row["old_confidence"] is not None else None,
                        "agreement_ratio": float(row["agreement_ratio"]) if row["agreement_ratio"] is not None else None,
                        "new_confidence": float(row["new_confidence"]) if row["new_confidence"] is not None else None,
                    },
                }
            )
        return result
