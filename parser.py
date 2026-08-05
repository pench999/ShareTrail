from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath


AUDIT_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"smbd_audit:\s*(?P<payload>.*)$"
)


@dataclass(frozen=True)
class AuditEvent:
    timestamp: datetime
    host: str
    user: str
    client_ip: str
    server_ip: str
    share: str
    operation: str
    result: str
    path: str
    dest_path: str | None
    extension: str
    top_folder: str
    raw: str


def parse_line(line: str, year: int | None = None) -> AuditEvent | None:
    raw = line.rstrip("\n")
    match = AUDIT_RE.match(raw)
    if not match:
        return None

    payload = match.group("payload")
    event_year = year or datetime.now().year
    timestamp = datetime.strptime(
        f"{event_year} {match.group('month')} {match.group('day')} {match.group('time')}",
        "%Y %b %d %H:%M:%S",
    )

    parts = payload.split("|")
    if len(parts) < 7:
        return None

    path = parts[6]
    dest_path = parts[7] if len(parts) > 7 else None
    target_path = dest_path or path
    suffix = PurePosixPath(target_path).suffix.lower()
    top_folder = _top_folder(target_path)

    return AuditEvent(
        timestamp=timestamp,
        host=match.group("host"),
        user=parts[0],
        client_ip=parts[1],
        server_ip=parts[2],
        share=parts[3],
        operation=parts[4],
        result=parts[5],
        path=path,
        dest_path=dest_path,
        extension=suffix,
        top_folder=top_folder,
        raw=raw,
    )


def parse_lines(lines: list[str], year: int | None = None) -> list[AuditEvent]:
    return [event for line in lines if (event := parse_line(line, year))]


def _top_folder(path: str) -> str:
    prefix = "/mnt/data/share/"
    if path.startswith(prefix):
        rest = path[len(prefix) :]
        return rest.split("/", 1)[0]
    parts = [part for part in path.split("/") if part]
    return parts[0] if parts else ""
