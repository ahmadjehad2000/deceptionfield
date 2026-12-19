FROM alpine:3.22
RUN apk add --no-cache postfix cyrus-sasl cyrus-sasl-login
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
