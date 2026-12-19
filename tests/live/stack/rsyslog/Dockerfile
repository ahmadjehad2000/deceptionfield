FROM alpine:3.22
RUN apk add --no-cache rsyslog rsyslog-tls
COPY rsyslog.conf /etc/rsyslog.conf
RUN sed -i 's/\r$//' /etc/rsyslog.conf && mkdir -p /var/log/dfv
CMD ["rsyslogd", "-n", "-f", "/etc/rsyslog.conf"]
