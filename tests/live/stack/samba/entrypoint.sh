#!/bin/sh
# Samba as an Active Directory domain controller for CORP (corp.dfv.test): a real KDC, LDAP and SMB server.
# Authentication and KDC activity is written to the container log, each event also as one JSON line.
set -eu
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision --realm=CORP.DFV.TEST --domain=CORP --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASSWORD" --use-rfc2307 \
    --option="dns forwarder = 127.0.0.11" \
    --option="log level = 1 auth_audit:3 auth_json_audit:3" \
    >/var/log/samba/provision.log 2>&1
  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
  # As a domain that does not enforce LDAP signing: tools bind over port 389 with NTLM, as they do against most
  # Windows domains.
  sed -i 's/^\[global\]$/[global]\n\tldap server require strong auth = no/' /etc/samba/smb.conf
fi
exec samba --foreground --no-process-group --debug-stdout
