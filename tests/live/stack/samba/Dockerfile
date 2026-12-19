FROM alpine:3.22
RUN apk add --no-cache samba-dc krb5 py3-cryptography py3-dnspython py3-markdown py3-setproctitle
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
