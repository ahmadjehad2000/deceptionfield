#!/bin/sh
# Gives this install's Cowrie its own identity (docs/fingerprinting.md): a host name, a kernel and an OpenSSH build,
# written once to FILE as Cowrie's COWRIE_<SECTION>_<OPTION> overrides, which compose.yaml hands the cowrie service.
# Cowrie's stock host name and its `ssh -V`, which disagrees with its own banner, are known honeypot tells
# (tests/fingerprint/tells.json).
# Every choice is a Debian 12 release, so it agrees with the Debian file tree Cowrie serves. An existing FILE is kept.
set -eu
out=${1:?usage: cowrie-persona.sh FILE}
if [ -s "$out" ]; then exit 0; fi
seed=$(od -An -N4 -tu4 /dev/urandom | tr -d ' \n')
tmp=$(mktemp "$out.XXXXXX")
awk -v seed="$seed" 'BEGIN {
  srand(seed)
  n = split("6.1.0-21-amd64|#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03);" \
            "6.1.0-22-amd64|#1 SMP PREEMPT_DYNAMIC Debian 6.1.94-1 (2024-06-21);" \
            "6.1.0-23-amd64|#1 SMP PREEMPT_DYNAMIC Debian 6.1.99-1 (2024-07-15);" \
            "6.1.0-25-amd64|#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26);" \
            "6.1.0-26-amd64|#1 SMP PREEMPT_DYNAMIC Debian 6.1.112-1 (2024-09-30)", kernels, ";")
  split(kernels[int(rand() * n) + 1], kernel, "|")
  m = split("deb12u2|OpenSSL 3.0.11 19 Sep 2023;deb12u3|OpenSSL 3.0.14 4 Jun 2024", builds, ";")
  split(builds[int(rand() * m) + 1], build, "|")
  r = split("web app db srv api build files backup mail ci git proxy", roles, " ")
  host = sprintf("%s%02d", roles[int(rand() * r) + 1], int(rand() * 12) + 1)
  if (rand() < 0.5) host = sprintf("%s-%02d", roles[int(rand() * r) + 1], int(rand() * 12) + 1)
  printf "COWRIE_HONEYPOT_HOSTNAME=%s\n", host
  printf "COWRIE_SHELL_KERNEL_VERSION=%s\n", kernel[1]
  printf "COWRIE_SHELL_KERNEL_BUILD_STRING='"'"'%s'"'"'\n", kernel[2]
  printf "COWRIE_SSH_VERSION='"'"'SSH-2.0-OpenSSH_9.2p1 Debian-2+%s'"'"'\n", build[1]
  printf "COWRIE_SHELL_SSH_VERSION='"'"'OpenSSH_9.2p1 Debian-2+%s, %s'"'"'\n", build[1], build[2]
}' > "$tmp"
chmod 644 "$tmp"
mv "$tmp" "$out"
