"""Prepare fresh private Compose fixtures. Run once in WSL/Linux with Docker Compose."""
import os
from pathlib import Path
import secrets
import subprocess

root = Path(__file__).resolve().parents[1]
os.chdir(root)
base = root/".local/compose"
base.mkdir(mode=0o700,parents=True,exist_ok=False)
manager, sensor, out = (base/name for name in ("manager","sensor","out"))
for directory in (manager,sensor,out):
    directory.mkdir()
for name in ("manager.key","pg.pass"):
    (manager/name).write_text(secrets.token_urlsafe(48))
(manager/"manager.toml").write_text('''hosts = ["localhost","127.0.0.1","manager"]
secret_file = "manager.key"
[postgres]
host = "postgres"
name = "deceptionfield"
user = "rf"
password_file = "pg.pass"
port = 5432
[destinations.archive]
type = "ndjson"
path = "/out/archive.ndjson"
''')
tls_dir = base / "collector-tls"
tls_dir.mkdir(mode=0o700)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
                "-subj", "/CN=manager", "-addext", "subjectAltName=DNS:manager",
                "-days", "30", "-out", tls_dir / "collector.crt", "-keyout", tls_dir / "collector.key"],
               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
(tls_dir / "collector.key").chmod(0o600)
(sensor / "collector.crt").write_bytes((tls_dir / "collector.crt").read_bytes())
(sensor/"sensor.toml").write_text('''manager = "https://manager:18722"
manager_ca_file = "collector.crt"
bind = "0.0.0.0"
credential_file = "sensor.key"
spool = "events.sqlite3"
''')
def compose(*args,env=None):
    subprocess.run(["docker","compose",*args],env=env,check=True)

compose("build","postgres","manager")
# Bind mounts retain host ownership. Keep the creating user as owner and grant
# the manager service group read-only access even under a restrictive umask.
compose("run","--rm","--no-deps","--user","0","--entrypoint","sh",
        "-v",f"{manager}:/setup:rw","manager","-ec",
        "chgrp 10001 /setup /setup/manager.toml /setup/manager.key /setup/pg.pass && "
        "chmod 0750 /setup && chmod 0640 /setup/manager.toml /setup/manager.key /setup/pg.pass")
compose("up","-d","--wait","postgres")
def admin(*args,extra=(),env=None):
    compose("run","--rm","--no-deps",*extra,"manager","--config","/config/manager.toml",*args,env=env)
admin("migrate")
admin("enroll","build","north","--out","/sensor/sensor.key",extra=("--user",str(os.getuid()),"-v",f"{sensor}:/sensor"))
password = secrets.token_urlsafe(24)
with (base/"operator.pass").open("x") as f:
    os.chmod(f.name,0o600)
    f.write(password)
admin("user","operator","north","operator",extra=("-e","RF_NEW_PASSWORD"),env=dict(os.environ,RF_NEW_PASSWORD=password))
admin("apply","/sample/workspace.yaml",extra=("-v",f"{root/'examples'}:/sample:ro"))
# Match the unprivileged container process without making the local secret directories writable by everyone.
compose("run","--rm","--no-deps","--user","0","--entrypoint","chown","sensor","-R","10001:10001","/sensor")
compose("run","--rm","--no-deps","--user","0","--entrypoint","chown","worker","10001:10001","/out")
compose("up","-d","manager","sensor","worker","ingress","collector")
print(f"Manager http://127.0.0.1:{os.environ.get('RF_MANAGER_PORT','19720')}/ · operator password in .local/compose/operator.pass")

