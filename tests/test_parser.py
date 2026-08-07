from parser import parse_line, parse_lines


def test_create_file_read_access_mask_is_low_audit_event():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|create_file|ok|"
        "0x100081|file|open|/mnt/data/share/report.xlsx",
        2026,
    )

    assert event is not None
    assert event.path == "/mnt/data/share/report.xlsx"
    assert event.access_mask == "0x100081"
    assert event.access_summary == "読み取り目的で開いた"
    assert "読み取り" in event.access_rights
    assert event.audit_category == "低"
    assert event.audit_reason == "読み取り系のopen"


def test_create_file_write_delete_access_mask_is_medium_audit_event():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|create_file|ok|"
        "0x13019f|file|open|/mnt/data/share/report.xlsx",
        2026,
    )

    assert event is not None
    assert event.path == "/mnt/data/share/report.xlsx"
    assert event.access_summary == "削除が可能な状態で開いた"
    assert event.audit_category == "中程度"
    assert event.audit_reason == "書き込みまたは削除権限を含むopen"


def test_create_file_acl_access_mask_is_acl_audit_event():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|create_file|ok|"
        "0x17019f|file|open|/mnt/data/share/report.xlsx",
        2026,
    )

    assert event is not None
    assert event.access_summary == "権限変更が可能な状態で開いた"
    assert event.audit_category == "ACL変更"
    assert event.audit_reason == "ACLまたは所有者変更権限を含むopen"


def test_open_uses_last_argument_as_path_and_mode_as_access_summary():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|open|ok|"
        "r|/mnt/data/share",
        2026,
    )

    assert event is not None
    assert event.path == "/mnt/data/share"
    assert event.access_summary == "読み取り"
    assert event.audit_category == "中程度"


def test_close_is_low_audit_event():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|close|ok|"
        "/mnt/data/share/report.xlsx",
        2026,
    )

    assert event is not None
    assert event.operation == "close"
    assert event.operation_label == "閉じる"
    assert event.path == "/mnt/data/share/report.xlsx"
    assert event.audit_category == "低"
    assert event.audit_reason == "ファイルまたはフォルダを閉じた"


def test_rename_extracts_source_and_destination_paths():
    event = parse_line(
        "Aug  5 07:27:44 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.0.11|10.22.0.11|share|rename|ok|"
        "/mnt/data/share/old.xlsx|/mnt/data/share/new.xlsx",
        2026,
    )

    assert event is not None
    assert event.path == "/mnt/data/share/old.xlsx"
    assert event.dest_path == "/mnt/data/share/new.xlsx"
    assert event.audit_category == "重要"
    assert event.audit_reason == "名前変更または移動"


def test_getxattr_keeps_attribute_name_as_access_summary():
    event = parse_line(
        "Aug  2 21:24:47 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|getxattr|ok|"
        "50.会計/report.xlsx|user.DOSATTRIB",
        2026,
    )

    assert event is not None
    assert event.path == "50.会計/report.xlsx"
    assert event.access_summary == "user.DOSATTRIB"
    assert event.audit_category == "その他"


def test_fsctl_is_low_audit_event():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|fsctl|ok|"
        "50.会計/report.xlsx",
        2026,
    )

    assert event is not None
    assert event.operation == "fsctl"
    assert event.audit_category == "低"
    assert event.audit_reason == "ファイルシステム制御"


def test_truenas_create_audit_json_is_parsed_as_smb_event():
    event = parse_line(
        '2026-08-07T15:07:34+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:07:34.479407Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "CREATE", '
        '"event_data": "{\\"parameters\\": {\\"DesiredAccess\\": \\"0x0012019f\\"}, '
        '\\"file_type\\": \\"FILE\\", \\"file\\": {\\"path\\": \\"test/bbb.txt\\"}, '
        '\\"result\\": {\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )

    assert event is not None
    assert event.host == "truenas-scale-kudo.local"
    assert event.timestamp.hour == 15
    assert event.user == "kudo"
    assert event.client_ip == "192.168.22.94"
    assert event.share == "share"
    assert event.operation == "create_file"
    assert event.path == "test/bbb.txt"
    assert event.access_mask == "0x0012019f"
    assert event.audit_category == "中程度"


def test_truenas_unlink_audit_json_is_important_event():
    event = parse_line(
        '2026-08-07T15:07:34+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:07:34.488939Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "UNLINK", '
        '"event_data": "{\\"file\\": {\\"type\\": \\"REGULAR\\", '
        '\\"path\\": \\"test/テスト/あいうえお.txt\\"}, '
        '\\"result\\": {\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )

    assert event is not None
    assert event.operation == "unlink"
    assert event.operation_label == "削除"
    assert event.path == "test/テスト/あいうえお.txt"
    assert event.audit_category == "重要"
    assert event.audit_reason == "削除操作"


def test_truenas_set_acl_audit_json_is_acl_event():
    event = parse_line(
        '2026-08-07T15:03:44+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:03:44.466584Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "SET_ACL", '
        '"event_data": "{\\"file\\": {\\"handle\\": {\\"type\\": \\"DEV_INO\\"}}, '
        '\\"result\\": {\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )

    assert event is not None
    assert event.operation == "set_nt_acl"
    assert event.operation_label == "ACL変更"
    assert event.audit_category == "ACL変更"
    assert event.audit_reason == "ACL変更"


def test_truenas_set_attr_audit_json_is_low_audit_event():
    event = parse_line(
        '2026-08-07T15:03:44+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:03:44.466584Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "SET_ATTR", '
        '"event_data": "{\\"file\\": {\\"path\\": \\"test/bbb.txt\\"}, '
        '\\"result\\": {\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )

    assert event is not None
    assert event.operation == "set_dos_attributes"
    assert event.operation_label == "DOS属性変更"
    assert event.path == "test/bbb.txt"
    assert event.audit_category == "低"
    assert event.audit_reason == "DOS属性変更"


def test_truenas_rename_uses_source_and_destination_paths():
    event = parse_line(
        '2026-08-07T15:02:40+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:02:40.472743Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "RENAME", '
        '"event_data": "{\\"src_file\\": {\\"type\\": \\"REGULAR\\", '
        '\\"path\\": \\"test/aaa.txt\\"}, \\"dst_file\\": {'
        '\\"path\\": \\"test/bbb.txt\\"}, \\"result\\": {'
        '\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )

    assert event is not None
    assert event.operation == "rename"
    assert event.path == "test/aaa.txt"
    assert event.dest_path == "test/bbb.txt"
    assert event.audit_category == "重要"


def test_truenas_set_acl_path_is_filled_from_prior_handle_event():
    create_line = (
        '2026-08-07T15:03:44+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:03:44.415612Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "CREATE", '
        '"event_data": "{\\"parameters\\": {\\"DesiredAccess\\": \\"0x0012019f\\"}, '
        '\\"file\\": {\\"path\\": \\"test/bbb.txt\\", \\"handle\\": {'
        '\\"type\\": \\"DEV_INO\\", \\"value\\": \\"185:128:0\\"}}, '
        '\\"result\\": {\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )
    set_acl_line = (
        '2026-08-07T15:03:44+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SMB[1442142]: @cee:{"TNAUDIT": {"success": true, '
        '"addr": "192.168.22.94", "user": "kudo", '
        '"time": "2026-08-07 06:03:44.466584Z", "svc": "SMB", '
        '"svc_data": "{\\"service\\": \\"share\\"}", "event": "SET_ACL", '
        '"event_data": "{\\"file\\": {\\"handle\\": {'
        '\\"type\\": \\"DEV_INO\\", \\"value\\": \\"185:128:0\\"}}, '
        '\\"result\\": {\\"value_parsed\\": \\"SUCCESS\\"}}"}}'
    )

    events = parse_lines([create_line, set_acl_line])

    assert len(events) == 2
    assert events[1].operation == "set_nt_acl"
    assert events[1].path == "test/bbb.txt"
    assert events[1].audit_category == "ACL変更"


def test_truenas_non_smb_audit_json_is_ignored():
    event = parse_line(
        '2026-08-07T15:07:34+00:00 192.168.22.31 truenas-scale-kudo.local '
        'TNAUDIT_SYSTEM[1]: @cee:{"TNAUDIT": {"svc": "SYSTEM", "event": "BOOT"}}'
    )

    assert event is None
