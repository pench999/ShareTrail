# ShareTrail

Samba audit log viewer for searching and summarizing file access events.

## Development

```bash
docker compose up --build
```

Open http://localhost:8501.

## Import Target

The app expects Samba audit log lines like:

```text
Aug  5 07:27:44 hch-filesrv smbd_audit: DOMAIN\user|client_ip|server_ip|share|operation|result|path
```

`rename` events may contain both source and destination paths.
