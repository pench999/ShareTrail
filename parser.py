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
    access_mask: str | None
    access_summary: str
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

    operation = parts[4]
    path, dest_path, access_mask, access_summary = _extract_event_details(operation, parts)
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
        operation=operation,
        result=parts[5],
        path=path,
        dest_path=dest_path,
        access_mask=access_mask,
        access_summary=access_summary,
        extension=suffix,
        top_folder=top_folder,
        raw=raw,
    )


def parse_lines(lines: list[str], year: int | None = None) -> list[AuditEvent]:
    return [event for line in lines if (event := parse_line(line, year))]


def _extract_event_details(
    operation: str, parts: list[str]
) -> tuple[str, str | None, str | None, str]:
    args = parts[6:]
    if not args:
        return "", None, None, ""

    access_mask = None
    access_summary = ""

    if operation == "rename":
        path = args[0] if len(args) >= 1 else ""
        dest_path = args[1] if len(args) >= 2 else None
        return path, dest_path, None, ""

    if operation == "create_file":
        access_mask = args[0] if args else None
        access_summary = _summarize_access_mask(access_mask)
        path = args[3] if len(args) >= 4 else _best_path_arg(args)
        return path, None, access_mask, access_summary

    if operation in {"open"}:
        return _best_path_arg(args), None, None, _open_mode_summary(args[0] if args else "")

    if operation in {"chdir"}:
        return args[-1], None, None, ""

    if operation in {"getxattr", "setxattr", "removexattr"}:
        return args[0], None, None, args[1] if len(args) >= 2 else ""

    if operation in {"get_alloc_size", "file_id_create", "fsctl", "statvfs"}:
        return _best_path_arg(args), None, None, ""

    return _best_path_arg(args), None, None, ""


def _best_path_arg(args: list[str]) -> str:
    for arg in reversed(args):
        if _looks_like_path(arg):
            return arg
    return args[-1] if args else ""


def _looks_like_path(value: str) -> bool:
    if not value:
        return False
    if value in {".", "/"}:
        return True
    if value.startswith("/"):
        return True
    if "/" in value:
        return True
    return False


def _open_mode_summary(mode: str) -> str:
    if not mode:
        return ""
    if "w" in mode or "a" in mode or "+" in mode:
        return "書き込み可能"
    if "r" in mode:
        return "読み取り"
    return mode


def _summarize_access_mask(mask_text: str | None) -> str:
    if not mask_text:
        return ""
    try:
        mask = int(mask_text, 16)
    except ValueError:
        return mask_text

    labels = []
    if mask & 0x1:
        labels.append("読み取り")
    if mask & 0x2:
        labels.append("書き込み")
    if mask & 0x4:
        labels.append("追記")
    if mask & 0x10:
        labels.append("拡張属性書き込み")
    if mask & 0x100:
        labels.append("属性変更")
    if mask & 0x10000:
        labels.append("削除権限")
    if mask & 0x40000:
        labels.append("ACL変更権限")
    if mask & 0x80000:
        labels.append("所有者変更権限")

    if not labels:
        return "アクセス権指定あり"
    return " / ".join(labels)


def _top_folder(path: str) -> str:
    prefix = "/mnt/data/share/"
    if path.startswith(prefix):
        rest = path[len(prefix) :]
        return rest.split("/", 1)[0]
    parts = [part for part in path.split("/") if part]
    return parts[0] if parts else ""
