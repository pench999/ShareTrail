from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath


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
    "set_dos_attributes": "DOS属性変更",
}

MEDIUM_OPERATIONS = {
    "open": "ファイルまたはフォルダを開いた",
    "close": "ファイルまたはフォルダを閉じた",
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


def parse_lines(lines: list[str], year: int | None = None) -> list[AuditEvent]:
    return [event for line in lines if (event := parse_line(line, year))]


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
    summary = []
    if "読み取り" in rights:
        summary.append("読み取り")
    if "書き込み" in rights:
        summary.append("書き込み")
    if "追記" in rights:
        summary.append("追記")
    if "拡張属性書き込み" in rights:
        summary.append("拡張属性書き込み")
    if "属性変更" in rights:
        summary.append("属性変更")
    if "削除権限" in rights:
        summary.append("削除権限")
    if "ACL変更権限" in rights:
        summary.append("ACL変更権限")
    if "所有者変更権限" in rights:
        summary.append("所有者変更権限")

    return " / ".join(summary) if summary else "読み取り系"


def _classify_event(operation: str, access_rights: str) -> tuple[str, str]:
    if operation == "create_file":
        rights = set(access_rights.split(" / ")) if access_rights else set()
        if "ACL変更権限" in rights or "所有者変更権限" in rights:
            return "ACL変更", "ACLまたは所有者変更権限を含むopen"
        if rights.intersection({"書き込み", "追記", "拡張属性書き込み", "属性変更", "削除権限"}):
            return "中程度", "書き込みまたは削除権限を含むopen"
        if rights:
            return "その他", "読み取り系のopen"
        return "中程度", "アクセス権指定を含むopen"

    if operation in IMPORTANT_OPERATIONS:
        return "重要", IMPORTANT_OPERATIONS[operation]
    if operation in ACL_OPERATIONS:
        return "ACL変更", ACL_OPERATIONS[operation]
    if operation in MEDIUM_OPERATIONS:
        return "中程度", MEDIUM_OPERATIONS[operation]
    return "その他", ""


def _top_folder(path: str) -> str:
    prefix = "/mnt/data/share/"
    if path.startswith(prefix):
        rest = path[len(prefix) :]
        return rest.split("/", 1)[0]
    parts = [part for part in path.split("/") if part]
    return parts[0] if parts else ""
