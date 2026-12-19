"""The local vendor stack of compose.yaml: `up [service ...]`, `down`, `versions`.

    uv run python tests/live/stack.py up            # everything (about 7 GB of RAM)
    uv run python tests/live/stack.py up splunk     # one or more of: splunk elastic elastic8 opensearch syslog wazuh smtp ad
    DF_LIVE_STACK=1 uv run pytest -q tests/live -k stack
    uv run python tests/live/stack.py down          # containers, network and volumes, all named dfv-*

`up` first writes .stack/ beside this file (git-ignored): a certificate authority, one server certificate for
localhost and the stack's names, and a random password per service. Nothing in it is a real credential, and
nothing here is printed. The tests read .stack/state.json.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import secrets
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATE = HERE / ".stack"
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml"), "--env-file", str(STATE / "env")]
SERVICES = ("splunk", "elastic", "elastic8", "opensearch", "syslog", "wazuh", "smtp", "ad")
NAMES = ("localhost", "dfv-splunk", "dfv-elastic", "dfv-elastic8", "dfv-syslog-ng", "dfv-rsyslog", "dfv-postfix",
         "mail.dfv.test")
PORTS = {"splunk_hec": 18088, "splunk_api": 18089, "splunk_tcp": 15140, "elastic": 19200, "elastic8": 19202,
         "opensearch": 19201, "syslog_ng": {"udp": 15514, "tcp": 16514, "tls": 16515, "lines": 16516},
         "rsyslog": {"udp": 15524, "tcp": 16524, "tls": 16525}, "smtp": 12525, "wazuh": 16534}


def _certificates(directory: Path) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    def pem(key) -> bytes:
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption())

    now = datetime.datetime.now(datetime.timezone.utc)
    span = (now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=30))
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dfv local test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(span[0]).not_valid_after(span[1])
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    names = [x509.DNSName(name) for name in NAMES] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(span[0]).not_valid_after(span[1])
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    encoded = cert.public_bytes(serialization.Encoding.PEM)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (directory / "server.crt").write_bytes(encoded)
    (directory / "server.key").write_bytes(pem(key))
    (directory / "splunk.pem").write_bytes(encoded + pem(key))  # Splunk reads the certificate and key from one file.
    # A second authority that signed nothing here: what a profile with the wrong ca_file holds.
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dfv another CA")])
    (directory / "other-ca.crt").write_bytes(
        x509.CertificateBuilder().subject_name(other_name).issuer_name(other_name).public_key(other.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(span[0]).not_valid_after(span[1])
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(other, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))


def prepare() -> dict:
    """Write .stack/ once and return its state."""
    path = STATE / "state.json"
    if path.exists():
        return json.loads(path.read_text())
    _certificates(STATE / "certs")

    def password() -> str:  # Letters, digits and one symbol: Splunk and Samba both want some complexity.
        return "Dfv1-" + secrets.token_urlsafe(18)

    state = {"ca": str(STATE / "certs" / "ca.crt"), "other_ca": str(STATE / "certs" / "other-ca.crt"),
             "ports": PORTS,
             "splunk": {"password": password(), "hec_token": "-".join(
                 secrets.token_hex(n) for n in (4, 2, 2, 2, 6))},
             "elastic": {"password": password()}, "smtp": {"password": password()},
             "ad": {"admin_password": password(), "user_password": password()}}
    (STATE / "env").write_text(
        f"DFV_SPLUNK_PASSWORD={state['splunk']['password']}\nDFV_SPLUNK_HEC_TOKEN={state['splunk']['hec_token']}\n"
        f"DFV_ELASTIC_PASSWORD={state['elastic']['password']}\nDFV_SMTP_PASSWORD={state['smtp']['password']}\n"
        f"DFV_AD_ADMIN_PASSWORD={state['ad']['admin_password']}\n", newline="\n")
    path.write_text(json.dumps(state, indent=1))
    return state


def compose(*arguments: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([*COMPOSE, *arguments], check=check)


WAZUH_INPUT = (r"s#<logall>no</logall>#<logall>yes</logall>#; s#<logall_json>no</logall_json>#<logall_json>yes"
               r"</logall_json>#; 0,/<remote>/s##<remote>\n    <connection>syslog</connection>\n    <port>5514</port>"
               r"\n    <protocol>tcp</protocol>\n    <allowed-ips>0.0.0.0/0</allowed-ips>\n  </remote>\n\n  <remote>#")


def _wazuh() -> None:
    """Give the Wazuh manager a syslog input over TCP and an archive of everything it takes in. Its image writes
    ossec.conf on the first start, so this waits for the manager, edits the file once and restarts it."""
    conf = "/var/ossec/etc/ossec.conf"
    script = (f"until grep -q 'Listening on port 1514' /var/ossec/logs/ossec.log 2>/dev/null; do sleep 2; done; "
              f"grep -q '<connection>syslog</connection>' {conf} || "
              f"{{ sed -i '{WAZUH_INPUT}' {conf} && /var/ossec/bin/wazuh-control restart >/dev/null 2>&1; }}")
    subprocess.run(["docker", "exec", "dfv-wazuh", "timeout", "300", "sh", "-c", script], check=True)


def up(services: list[str]) -> None:
    prepare()
    profiles = [flag for name in (services or ["all"]) for flag in ("--profile", name)]
    compose(*profiles, "up", "-d", "--build")
    if not services or "wazuh" in services:
        _wazuh()
    print("Started. Splunk takes about two minutes and Elasticsearch about one before they answer; "
          "the tests wait for them.")


def down() -> None:
    if not (STATE / "env").exists():
        prepare()
    compose("--profile", "all", "down", "--volumes", "--remove-orphans")


def versions() -> None:
    """Each running stack container's image and digest, for docs/verification.md."""
    listed = subprocess.run(["docker", "ps", "--filter", "name=dfv-", "--format", "{{.Names}}\t{{.Image}}"],
                            capture_output=True, text=True, check=True).stdout.split("\n")
    for line in filter(None, listed):
        name, image = line.split("\t")
        digest = subprocess.run(["docker", "image", "inspect", image, "--format",
                                 "{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}"],
                                capture_output=True, text=True).stdout.strip()
        print(f"{name}\t{image}\t{digest}")


def main(arguments: list[str]) -> int:
    if arguments[:1] == ["up"] and all(name in SERVICES for name in arguments[1:]):
        up(arguments[1:])
    elif arguments == ["down"]:
        down()
    elif arguments == ["versions"]:
        versions()
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
