from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import PurePosixPath
from zoneinfo import ZoneInfo


DISPLAY_TIMEZONE = ZoneInfo("Asia/Tokyo")

OPERATION_LABELS = {
    "connect": "接続",
    "disconnect": "切断",
    "mkdir": "フォルダ作成",
    "rmdir": "フォルダ削除",
    "open": "開く",
    "close": "閉じる",
    "read": "読み取り",
    "write": "書き込み",
    "pread": "読み取り",
    "pread_send": "読み取り",
    "pread_recv": "読み取り",
    "pwrite": "書き込み",
    "pwrite_send": "書き込み",
    "pwrite_recv": "書き込み",
    "create_file": "ファイルを開く/作成",
    "unlink": "削除",
    "rename": "名前の変更",
    "chmod": "権限変更",
    "fchmod": "権限変更",
    "chown": "所有者変更",
    "fchown": "所有者変更",
    "set_nt_acl": "ACL変更",
    "get_nt_acl": "ACL取得",
    "setxattr": "拡張属性の設定",
    "getxattr": "拡張属性の取得",
    "listxattr": "拡張属性一覧の取得",
    "flistxattr": "拡張属性一覧の取得",
    "removexattr": "拡張属性の削除",
    "set_dos_attributes": "DOS属性変更",
    "get_dos_attributes": "DOS属性取得",
    "kernel_flock": "ファイルロック",
    "strict_lock_check": "ロック確認",
}

RESULT_LABELS = {
    "ok": "成功",
    "fail": "失敗",
}

IMPORTANT_OPERATIONS = {
    "unlink": "削除操作",
    "rename": "名前変更または移動",
    "setxattr": "拡張属性の設定",
    "removexattr": "拡張属性の削除",
}

LOW_OPERATIONS = {
    "close": "ファイルまたはフォルダを閉じた",
    "fsctl": "ファイルシステム制御",
    "set_dos_attributes": "DOS属性変更",
}

MEDIUM_OPERATIONS = {
    "open": "ファイルまたはフォルダを開いた",
    "kernel_flock": "ファイルロック操作",
    "strict_lock_check": "ロック確認",
    "pread": "読み取り",
    "pread_send": "読み取り要求",
    "pread_recv": "読み取り完了",
    "pwrite": "書き込み",
    "pwrite_send": "書き込み要求",
    "pwrite_recv": "書き込み完了",
}

ACL_OPERATIONS = {
    "set_nt_acl": "ACL変更",
    "chmod": "POSIX権限変更",
    "fchmod": "POSIX権限変更",
    "chown": "所有者変更",
    "fchown": "所有者変更",
}

ACCESS_RIGHT_BITS = (
    (0x1, "読み取り"),
    (0x2, "書き込み"),
    (0x4, "追記"),
    (0x8, "拡張属性読み取り"),
    (0x10, "拡張属性書き込み"),
    (0x80, "属性読み取り"),
    (0x100, "属性変更"),
    (0x10000, "削除権限"),
    (0x20000, "権限情報読み取り"),
    (0x40000, "ACL変更権限"),
    (0x80000, "所有者変更権限"),
    (0x100000, "同期"),
)

AUDIT_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"smbd_audit:\s*(?P<payload>.*)$"
)
TRUENAS_CEE_MARKER = "@cee:"
TRUENAS_EVENT_MAP = {
    "AUTHENTICATION": "connect",
    "CLOSE": "close",
    "CREATE": "create_file",
    "DISCONNECT": "disconnect",
    "READ": "pread",
    "RENAME": "rename",
    "SET_ATTR": "set_dos_attributes",
    "SET_ACL": "set_nt_acl",
    "UNLINK": "unlink",
    "WRITE": "pwrite",
}


@dataclass(frozen=True)
class AuditEvent:
    timestamp: datetime
    host: str
    user: str
    client_ip: str
    server_ip: str
    share: str
    operation: str
    operation_label: str
    result: str
    result_label: str
    path: str
    dest_path: str | None
    access_mask: str | None
    access_summary: str
    access_rights: str
    audit_category: str
    audit_reason: str
    extension: str
    top_folder: str
    raw: str


def parse_line(line: str, year: int | None = None) -> AuditEvent | None:
    raw = line.rstrip("\n")
    if TRUENAS_CEE_MARKER in raw:
        return _parse_truenas_audit_line(raw)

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
    path, dest_path, access_mask, access_summary, access_rights = _extract_event_details(
        operation, parts
    )
    audit_category, audit_reason = _classify_event(operation, access_rights)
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
        operation_label=OPERATION_LABELS.get(operation, operation),
        result=parts[5],
        result_label=RESULT_LABELS.get(parts[5], parts[5]),
        path=path,
        dest_path=dest_path,
        access_mask=access_mask,
        access_summary=access_summary,
        access_rights=access_rights,
        audit_category=audit_category,
        audit_reason=audit_reason,
        extension=suffix,
        top_folder=top_folder,
        raw=raw,
    )


def _parse_truenas_audit_line(raw: str) -> AuditEvent | None:
    try:
        payload = raw.split(TRUENAS_CEE_MARKER, 1)[1].strip()
        audit = json.loads(payload).get("TNAUDIT")
    except (IndexError, json.JSONDecodeError, AttributeError):
        return None

    if not audit or audit.get("svc") != "SMB":
        return None

    try:
        event_data = json.loads(audit.get("event_data") or "{}")
    except json.JSONDecodeError:
        event_data = {}
    try:
        svc_data = json.loads(audit.get("svc_data") or "{}")
    except json.JSONDecodeError:
        svc_data = {}

    event_name = str(audit.get("event") or "").upper()
    operation = TRUENAS_EVENT_MAP.get(event_name, event_name.lower())
    result = "ok" if audit.get("success") is True else "fail"
    timestamp = _parse_truenas_time(str(audit.get("time") or ""))
    host = _syslog_host(raw)

    file_data = _truenas_primary_file(event_data)
    path = str(file_data.get("path") or "")
    dest_path = _truenas_dest_path(event_data)
    access_mask = _truenas_access_mask(event_data)
    access_rights = _access_rights(access_mask)
    access_summary = _truenas_access_summary(operation, access_rights, event_data)
    audit_category, audit_reason = _classify_event(operation, access_rights)
    if operation == "set_nt_acl":
        audit_category, audit_reason = "ACL変更", "ACL変更"

    target_path = dest_path or path
    return AuditEvent(
        timestamp=timestamp,
        host=host,
        user=str(audit.get("user") or ""),
        client_ip=str(audit.get("addr") or ""),
        server_ip="",
        share=str(svc_data.get("service") or ""),
        operation=operation,
        operation_label=OPERATION_LABELS.get(operation, operation),
        result=result,
        result_label=RESULT_LABELS.get(result, result),
        path=path,
        dest_path=dest_path,
        access_mask=access_mask,
        access_summary=access_summary,
        access_rights=access_rights,
        audit_category=audit_category,
        audit_reason=audit_reason,
        extension=PurePosixPath(target_path).suffix.lower(),
        top_folder=_top_folder(target_path),
        raw=raw,
    )


def parse_lines(lines: list[str], year: int | None = None) -> list[AuditEvent]:
    events = []
    handle_paths: dict[str, str] = {}
    for line in lines:
        event = parse_line(line, year)
        if not event:
            continue

        handle = _truenas_handle_value(line)
        if event.path and handle:
            handle_paths[handle] = event.path
        elif not event.path and handle and handle in handle_paths:
            path = handle_paths[handle]
            event = replace(
                event,
                path=path,
                extension=PurePosixPath(path).suffix.lower(),
                top_folder=_top_folder(path),
            )

        events.append(event)
    return events


def _parse_truenas_time(value: str) -> datetime:
    if not value:
        return datetime.now(DISPLAY_TIMEZONE).replace(tzinfo=None)
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(DISPLAY_TIMEZONE).replace(tzinfo=None)
    except ValueError:
        return datetime.now(DISPLAY_TIMEZONE).replace(tzinfo=None)


def _syslog_host(raw: str) -> str:
    prefix = raw.split(TRUENAS_CEE_MARKER, 1)[0]
    parts = prefix.split()
    return parts[2] if len(parts) >= 3 else ""


def _truenas_access_mask(event_data: dict) -> str | None:
    params = event_data.get("parameters")
    if not isinstance(params, dict):
        return None
    return params.get("DesiredAccess")


def _truenas_dest_path(event_data: dict) -> str | None:
    for key in ("dst_file", "destination", "new_file"):
        value = event_data.get(key)
        if isinstance(value, dict) and value.get("path"):
            return str(value["path"])
        if isinstance(value, str):
            return value
    return None


def _truenas_primary_file(event_data: dict) -> dict:
    for key in ("file", "src_file"):
        value = event_data.get(key)
        if isinstance(value, dict):
            return value
    return {}


def _truenas_handle_value(raw: str) -> str | None:
    if TRUENAS_CEE_MARKER not in raw:
        return None
    try:
        payload = raw.split(TRUENAS_CEE_MARKER, 1)[1].strip()
        audit = json.loads(payload).get("TNAUDIT") or {}
        event_data = json.loads(audit.get("event_data") or "{}")
    except (IndexError, json.JSONDecodeError, AttributeError):
        return None

    for key in ("file", "src_file", "dst_file"):
        value = event_data.get(key)
        if not isinstance(value, dict):
            continue
        handle = value.get("handle")
        if isinstance(handle, dict) and handle.get("value"):
            return str(handle["value"])
    return None


def _truenas_access_summary(operation: str, access_rights: str, event_data: dict) -> str:
    if operation == "create_file":
        return _summarize_access_rights(access_rights)
    operations = event_data.get("operations")
    if operation == "close" and isinstance(operations, dict):
        read_cnt = operations.get("read_cnt", "0")
        read_bytes = operations.get("read_bytes", "0")
        write_cnt = operations.get("write_cnt", "0")
        write_bytes = operations.get("write_bytes", "0")
        return f"読み取り {read_cnt}回/{read_bytes}B, 書き込み {write_cnt}回/{write_bytes}B"
    result = event_data.get("result")
    if isinstance(result, dict):
        return str(result.get("value_parsed") or "")
    return ""


def _extract_event_details(
    operation: str, parts: list[str]
) -> tuple[str, str | None, str | None, str, str]:
    args = parts[6:]
    if not args:
        return "", None, None, "", ""

    access_mask = None
    access_summary = ""
    access_rights = ""

    if operation == "rename":
        path = args[0] if len(args) >= 1 else ""
        dest_path = args[1] if len(args) >= 2 else None
        return path, dest_path, None, "", ""

    if operation == "create_file":
        access_mask = args[0] if args else None
        access_rights = _access_rights(access_mask)
        access_summary = _summarize_access_rights(access_rights)
        path = args[3] if len(args) >= 4 else _best_path_arg(args)
        return path, None, access_mask, access_summary, access_rights

    if operation in {"open"}:
        return _best_path_arg(args), None, None, _open_mode_summary(args[0] if args else ""), ""

    if operation in {"chdir"}:
        return args[-1], None, None, "", ""

    if operation in {"getxattr", "setxattr", "removexattr", "fgetxattr", "fsetxattr", "fremovexattr"}:
        return args[0], None, None, args[1] if len(args) >= 2 else "", ""

    if operation in {"get_alloc_size", "file_id_create", "fsctl", "statvfs"}:
        return _best_path_arg(args), None, None, "", ""

    return _best_path_arg(args), None, None, "", ""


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


def _access_rights(mask_text: str | None) -> str:
    if not mask_text:
        return ""
    try:
        mask = int(mask_text, 16)
    except ValueError:
        return mask_text

    return " / ".join(label for bit, label in ACCESS_RIGHT_BITS if mask & bit)


def _summarize_access_rights(access_rights: str) -> str:
    if not access_rights:
        return "アクセス権指定あり"

    rights = set(access_rights.split(" / "))
    if "ACL変更権限" in rights or "所有者変更権限" in rights:
        return "権限変更が可能な状態で開いた"
    if "削除権限" in rights:
        return "削除が可能な状態で開いた"
    if rights.intersection({"書き込み", "追記"}):
        return "書き込みが可能な状態で開いた"
    if rights.intersection({"拡張属性書き込み", "属性変更"}):
        return "属性変更が可能な状態で開いた"
    if rights.intersection({"読み取り", "属性読み取り", "拡張属性読み取り", "権限情報読み取り"}):
        return "読み取り目的で開いた"
    return "アクセス権指定あり"


def _classify_event(operation: str, access_rights: str) -> tuple[str, str]:
    if operation == "create_file":
        rights = set(access_rights.split(" / ")) if access_rights else set()
        if "ACL変更権限" in rights or "所有者変更権限" in rights:
            return "ACL変更", "ACLまたは所有者変更権限を含むopen"
        if rights.intersection({"書き込み", "追記", "拡張属性書き込み", "属性変更", "削除権限"}):
            return "中程度", "書き込みまたは削除権限を含むopen"
        if rights:
            return "低", "読み取り系のopen"
        return "中程度", "アクセス権指定を含むopen"

    if operation in IMPORTANT_OPERATIONS:
        return "重要", IMPORTANT_OPERATIONS[operation]
    if operation in ACL_OPERATIONS:
        return "ACL変更", ACL_OPERATIONS[operation]
    if operation in MEDIUM_OPERATIONS:
        return "中程度", MEDIUM_OPERATIONS[operation]
    if operation in LOW_OPERATIONS:
        return "低", LOW_OPERATIONS[operation]
    return "その他", ""


def _top_folder(path: str) -> str:
    prefix = "/mnt/data/share/"
    if path.startswith(prefix):
        rest = path[len(prefix) :]
        return rest.split("/", 1)[0]
    parts = [part for part in path.split("/") if part]
    return parts[0] if parts else ""
