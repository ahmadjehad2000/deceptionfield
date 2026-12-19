#!/bin/sh
# Postfix as a submission server: STARTTLS required before AUTH, AUTH required to send, local delivery to a
# Maildir that the tests read back.
set -eu
adduser -D soc 2>/dev/null || true
cp /certs/server.crt /etc/postfix/server.crt
cp /certs/server.key /etc/postfix/server.key
chmod 600 /etc/postfix/server.key
postconf -e "myhostname=mail.dfv.test" "mydomain=dfv.test" "myorigin=dfv.test" \
  "mydestination=dfv.test, mail.dfv.test, localhost" "inet_interfaces=all" "inet_protocols=ipv4" \
  "home_mailbox=Maildir/" "maillog_file=/dev/stdout" "smtputf8_enable=yes" \
  "smtpd_tls_cert_file=/etc/postfix/server.crt" "smtpd_tls_key_file=/etc/postfix/server.key" \
  "smtpd_sasl_type=cyrus" "smtpd_sasl_path=smtpd" "cyrus_sasl_config_path=/etc/sasl2" \
  "smtpd_sasl_local_domain=dfv.test"
postconf -M "submission/inet=submission inet n - n - - smtpd"
postconf -P "submission/inet/smtpd_tls_security_level=encrypt" "submission/inet/smtpd_sasl_auth_enable=yes" \
  "submission/inet/smtpd_tls_auth_only=yes" \
  "submission/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject"
mkdir -p /etc/sasl2
printf 'pwcheck_method: auxprop\nauxprop_plugin: sasldb\nmech_list: PLAIN LOGIN\n' > /etc/sasl2/smtpd.conf
printf '%s' "$SMTP_PASSWORD" | saslpasswd2 -c -p -u dfv.test notifier
chown postfix /etc/sasl2/sasldb2
newaliases
exec postfix start-fg
