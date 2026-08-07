from parser import parse_line


def test_create_file_read_access_mask_extracts_path_and_read_summary():
    event = parse_line(
        "Aug  2 16:53:43 hch-filesrv smbd_audit: "
        "HCH-JA\\user|10.22.4.118|10.22.4.118|share|create_file|ok|"
        "0x100081|file|open|/mnt/data/share/report.xlsx",
        2026,
    )

    assert event is not None
    assert event.path == "/mnt/data/share/report.xlsx"
    assert event.access_mask == "0x100081"
    assert event.access_summary == "読み取り"
    assert "読み取り" in event.access_rights
    assert event.audit_category == "その他"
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
    assert event.access_summary == (
        "読み取り / 書き込み / 追記 / 拡張属性書き込み / 属性変更 / 削除権限"
    )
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
    assert "ACL変更権限" in event.access_summary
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
