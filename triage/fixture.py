"""Read-only access to the local log fixture (JSONL files shaped like Sentinel / Defender tables).

Workers only ever see a ReadOnlyFixture: tables are tuples and rows are
MappingProxyType, so a worker cannot modify what it reads. There is no write
method at all.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Iterable, Mapping

from .schema import parse_time

TIME_FIELDS = ("TimeGenerated", "Timestamp")
Row = Mapping[str, object]


def _freeze(value):
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    return value


class ReadOnlyFixture:
    def __init__(self, tables: Mapping[str, Iterable[Mapping]]):
        self._tables: dict[str, tuple[Row, ...]] = {
            name: tuple(_freeze(dict(r)) for r in rows) for name, rows in tables.items()
        }
        self._by_id: dict[str, tuple[str, Row]] = {}
        self._times: dict[str, datetime] = {}
        for name, rows in self._tables.items():
            for row in rows:
                rid = row["RowId"]
                if rid in self._by_id:
                    raise ValueError(f"duplicate RowId {rid}")
                self._by_id[rid] = (name, row)
                for f in TIME_FIELDS:
                    if f in row:
                        self._times[rid] = parse_time(row[f])
                        break

    @classmethod
    def load(cls, directory: Path) -> "ReadOnlyFixture":
        tables = {}
        for path in sorted(Path(directory).glob("*.jsonl")):
            with path.open() as fh:
                tables[path.stem] = [json.loads(line) for line in fh if line.strip()]
        return cls(tables)

    def table_names(self) -> tuple[str, ...]:
        return tuple(self._tables)

    def table(self, name: str) -> tuple[Row, ...]:
        return self._tables.get(name, ())

    def get(self, row_id: str) -> Row | None:
        hit = self._by_id.get(row_id)
        return hit[1] if hit else None

    def table_of(self, row_id: str) -> str | None:
        hit = self._by_id.get(row_id)
        return hit[0] if hit else None

    def has(self, row_id: str) -> bool:
        return row_id in self._by_id

    def time_of(self, row: Row) -> datetime | None:
        return self._times.get(row["RowId"])

    def select(self, table: str, where: Callable[[Row], bool] | None = None,
               start: datetime | None = None, end: datetime | None = None) -> list[Row]:
        """Rows of `table` matching `where`, optionally with start <= time < end."""
        out = []
        for row in self.table(table):
            if start is not None or end is not None:
                t = self.time_of(row)
                if t is None or (start is not None and t < start) or (end is not None and t >= end):
                    continue
            if where is None or where(row):
                out.append(row)
        return out

    def to_plain(self) -> dict[str, list[dict]]:
        """Mutable deep copy, for building test variants. The original stays untouched."""
        def thaw(v):
            if isinstance(v, tuple):
                return [thaw(x) for x in v]
            if isinstance(v, Mapping):
                return {k: thaw(x) for k, x in v.items()}
            return v
        return {name: [thaw(r) for r in rows] for name, rows in self._tables.items()}
