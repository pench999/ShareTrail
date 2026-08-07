FROM debian:12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends rsyslog \
    && rm -rf /var/lib/apt/lists/*

COPY rsyslog.conf /etc/rsyslog.conf

RUN mkdir -p /logs/syslog

EXPOSE 5514/tcp 5514/udp

CMD ["rsyslogd", "-n", "-f", "/etc/rsyslog.conf"]
