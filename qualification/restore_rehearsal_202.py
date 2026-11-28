"""Rehearse local recovery in two newly created databases on a disposable loopback PostgreSQL.

Runs source-checkout migrations. Never starts a manager, worker, listener, connector or sensor.
Use the existing isolated lab admin TOML only for creating unique fixture roles and databases.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time
import tomllib
from uuid import uuid4
import zipfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import psycopg
from psycopg import sql


def inventory(conn):
    tables = conn.execute("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename").fetchall()
    result = {}
    for (table,) in tables:
        query = sql.SQL("SELECT row_to_json(t)::text FROM {} t ORDER BY row_to_json(t)::text").format(sql.Identifier(table))
        rows = [row[0] for row in conn.execute(query)]
        result[table] = (len(rows),hashlib.sha256(json.dumps(rows).encode()).hexdigest())
    return result


def run(args):
    admin_path = args.admin_config.resolve()
    admin = tomllib.loads(admin_path.read_text("utf-8"))["postgres"]
    if admin["host"] not in ("127.0.0.1","::1") or admin["user"] != "qual202":
        raise ValueError("Use the disposable local qualification cluster")
    sid = uuid4().hex[:12]
    source, target, role = [f"df202_restore_{label}_{sid}" for label in ("source","target","operator")]
    root = args.private_lab.resolve()/sid
    root.mkdir(mode=0o700,parents=True)
    app = root/"source"
    app.mkdir(mode=0o700)
    restored = root/"restored"
    restored.mkdir(mode=0o700)
    key_store = root/"independent-key-store"
    key_store.mkdir(mode=0o700)
    access = secrets.token_urlsafe(32)
    conn_opts = dict(host=admin["host"], port=admin["port"], user=role, password=access)
    with psycopg.connect(host=admin["host"],port=admin["port"],dbname=admin["name"],user=admin["user"],
                         password=(admin_path.parent/admin["password_file"]).read_text().strip(),autocommit=True) as control:
        control.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role),sql.Literal(access)))
        for database in (source,target):
            control.execute(sql.SQL("CREATE DATABASE {} OWNER {} TEMPLATE template0 ENCODING 'UTF8'").format(
                sql.Identifier(database),sql.Identifier(role)))
    config = app/"manager.toml"
    config.write_text(f'recovery_deployment_id="lab-restore"\nsecret_file="manager.key"\nhosts=["localhost","testserver"]\n[postgres]\nname="{source}"\n'
            f'user="{role}"\nhost="{admin["host"]}"\nport={admin["port"]}\npassword_file="pg.pass"\n')
    (app/"pg.pass").write_text(access)
    (app/"manager.key").write_text(secrets.token_hex(32))
    (app/"webhook.key").write_text(secrets.token_hex(32))
    sensor_token = secrets.token_urlsafe(32)
    (app/"sensor.key").write_text(sensor_token)
    (app/"sensor.toml").write_text('manager="https://localhost:9443"\ncredential_file="sensor.key"\n')
    trust = Ed25519PrivateKey.generate().public_key()
    (app/"pack-public.pem").write_bytes(trust.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
    os.environ.update(DJANGO_SETTINGS_MODULE="deceptionfield.settings",DECEPTIONFIELD_CONFIG=str(config))
    import django
    django.setup()
    from django.core.management import call_command
    from django.test import Client
    from deceptionfield import models as m
    from deceptionfield.sensor import Spool
    from deceptionfield.services import digest
    from qualification.shift_removal import seed_retained
    call_command("migrate",verbosity=0)
    client = Client(HTTP_HOST="localhost")
    finding = seed_retained(client)
    session_key = client.session.session_key
    sensor = finding.evidence.sensor
    sensor.credential = digest(sensor_token)
    sensor.save(update_fields=["credential"])
    member = m.Membership.objects.get()
    case = m.JiraCase.objects.create(finding=finding,host="fixture.atlassian.net",cloud_id=uuid4(),project="LAB",
                                     actor=member.user.username,approved_by=member.user,marker="lab-recovery")
    now = datetime.now(timezone.utc)
    cursor = m.GcpAuditSource.objects.create(site_id="lab",project="fixture-project",start=now,through=now,page="fixture-page",window_end=now)
    spool = Spool(app/"sensor.db",64)
    event = {"id":str(uuid4()),"observed":now.isoformat(),"revision":sensor.desired_id,"action":"GET","outcome":"served"}
    spool.append(event)
    with spool.db:
        spool.put("desired",{"revision":sensor.desired_id})
    with sqlite3.connect(root/"consistent-spool.db") as spool_copy:
        spool.db.backup(spool_copy)
    spool.db.close()
    env = dict(os.environ,PGHOST=admin["host"],PGPORT=str(admin["port"]),PGUSER=role,PGPASSWORD=access)
    dump_bin, restore_bin = (args.pg_bin/name for name in ("pg_dump","pg_restore"))
    dump = subprocess.run([str(dump_bin),"-Fc","--no-owner","--no-privileges","--dbname",source],capture_output=True,check=True,env=env).stdout
    with psycopg.connect(dbname=source,**conn_opts) as conn:
        baseline = inventory(conn)
        db_version = conn.info.server_version
    members = ["manager.toml","pg.pass","manager.key","webhook.key","pack-public.pem","sensor.key","sensor.toml"]
    archive = io.BytesIO()
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("postgres.dump",dump)
        for name in members:
            bundle.write(app/name,name)
        bundle.write(root/"consistent-spool.db","sensor.db")
    wrapping = AESGCM.generate_key(256)
    (key_store/"restore.key").write_bytes(wrapping)
    nonce=os.urandom(12)
    sealed = root/"backup.aesgcm"
    sealed.write_bytes(nonce+AESGCM(wrapping).encrypt(nonce,archive.getvalue(),b"df-isolated-recovery-v1"))
    # Synthetic decisions made after backup, independently reviewed from a still-available authority.
    client.logout()
    mutation = m.ApiMutation.objects.create(sensor=sensor,actor=member.user,key="recovery-check",
        fingerprint=hashlib.sha256(b"fixture-intent").hexdigest(),correlation=uuid4(),result={"applied":True})
    sensor.credential = "!"+secrets.token_hex(30)
    sensor.retired = True
    sensor.save(update_fields=["credential","retired"])
    m.Membership.objects.filter(pk=member.pk).delete()
    case.state,case.issue_id,case.issue_key="linked","12345","LAB-1"
    case.save(update_fields=["state","issue_id","issue_key"])
    # The authority operates outside the backed-up manager and keeps the latest digest/sequence.
    authority = Ed25519PrivateKey.generate()
    checkpoint, sig, public = (key_store/name for name in ("checkpoint.json","checkpoint.sig","authority.pub"))
    gate_command = [sys.executable,"-m","deceptionfield.restore_gate"]
    subprocess.run([*gate_command,"--config",str(config),"capture","--sequence","2","--output",str(checkpoint)],
                   check=True,capture_output=True)
    snapshot = checkpoint.read_bytes()
    sig.write_bytes(authority.sign(snapshot))
    public.write_bytes(authority.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
    latest = hashlib.sha256(snapshot).hexdigest()
    def admission():
        return subprocess.run([*gate_command,"--config",str(restored/"manager.toml"),"verify",
            "--checkpoint",str(checkpoint),"--signature",str(sig),"--public-key",str(public),
            "--latest-sha256",latest,"--latest-sequence","2","--max-age-seconds","900"],capture_output=True)
    start = time.monotonic()
    data = sealed.read_bytes()
    plain = AESGCM((key_store/"restore.key").read_bytes()).decrypt(data[:12],data[12:],b"df-isolated-recovery-v1")
    with zipfile.ZipFile(io.BytesIO(plain)) as bundle:
        for name in [*members,"sensor.db"]:
            (restored/name).write_bytes(bundle.read(name))
        # Windows pg_restore needs a seekable binary archive; never pipe this archive through a text shell.
        private_dump = restored/"restore-input.pgdump"
        try:
            private_dump.write_bytes(bundle.read("postgres.dump"))
            proc = subprocess.run([str(restore_bin),"--format=custom","--single-transaction","--exit-on-error",
                "--no-owner","--no-privileges","--dbname",target,str(private_dump)],capture_output=True,env=env)
            if proc.returncode:
                safe = [line[:240] for line in proc.stderr.decode(errors="replace").splitlines()
                        if line.startswith("pg_restore: error:") and "INSERT" not in line]
                raise ValueError("Restore failed: " + str(safe[:1]))
        finally:
            private_dump.unlink(missing_ok=True)
    assert all((restored/name).read_bytes()==(app/name).read_bytes() for name in members)
    target_config = restored/"manager.toml"
    target_config.write_text(target_config.read_text().replace(f'name="{source}"',f'name="{target}"'))
    hold = admission()
    report = json.loads(hold.stderr)
    assert hold.returncode == 1 and report["decision"] == "hold"
    for name in ("deceptionfield_sensor","deceptionfield_membership","deceptionfield_jiracase","deceptionfield_apimutation","django_session"):
        assert name in report["reason"]
    with psycopg.connect(dbname=target,**conn_opts) as conn:
        after = inventory(conn)
        assert baseline == after
        assert conn.execute("SELECT credential,retired FROM deceptionfield_sensor WHERE name=%s",(sensor.pk,)).fetchone() == (digest(sensor_token),False)
        assert conn.execute("SELECT count(*) FROM deceptionfield_membership").fetchone()[0] == 1
        assert conn.execute("SELECT state FROM deceptionfield_jiracase").fetchone()[0] != "linked"
        assert conn.execute("SELECT page FROM deceptionfield_gcpauditsource WHERE id=%s",(cursor.pk,)).fetchone()[0] == "fixture-page"
        assert conn.execute("SELECT count(*) FROM django_session WHERE session_key=%s",(session_key,)).fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM deceptionfield_apimutation").fetchone()[0] == 0
        # Quarantine is maintained by leaving all services stopped; reconcile only these synthetic rows.
        conn.execute("DELETE FROM django_session WHERE session_key=%s",(session_key,))
        conn.execute("INSERT INTO deceptionfield_apimutation(id,sensor_id,actor_id,key,fingerprint,correlation,result,at) "
                     "VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s)",(mutation.pk,sensor.pk,mutation.actor_id,mutation.key,
                      mutation.fingerprint,mutation.correlation,json.dumps(mutation.result),mutation.at))
        conn.execute("SELECT setval(pg_get_serial_sequence('deceptionfield_apimutation','id'),%s)",(mutation.pk,))
        conn.execute("UPDATE deceptionfield_sensor SET credential=%s, retired=true WHERE name=%s",(sensor.credential,sensor.pk))
        conn.execute("DELETE FROM deceptionfield_membership WHERE id=%s",(member.pk,))
        conn.execute("UPDATE deceptionfield_jiracase SET state=%s, issue_id=%s, issue_key=%s WHERE finding_id=%s",
                     (case.state,case.issue_id,case.issue_key,finding.pk))
        assert conn.execute("SELECT retired FROM deceptionfield_sensor").fetchone()[0]
        assert conn.execute("SELECT count(*) FROM deceptionfield_membership").fetchone()[0] == 0
        assert conn.execute("SELECT issue_key FROM deceptionfield_jiracase").fetchone()[0] == case.issue_key
    with sqlite3.connect(restored/"sensor.db") as sensor_db:
        row = sensor_db.execute("SELECT id,body FROM pending").fetchone()
        assert row[0]==event["id"] and json.loads(row[1])==event
    matched = admission()
    assert matched.returncode == 0, matched.stderr.decode()
    cookie_check = """
import django, sys
django.setup()
from django.conf import settings
from django.test import Client
client = Client(HTTP_HOST="localhost")
client.cookies[settings.SESSION_COOKIE_NAME] = sys.stdin.read().strip()
response = client.get("/api/v1/sensors/")
assert response.status_code == 401
print(response.status_code)
"""
    rejected = subprocess.run([sys.executable,"-c",cookie_check],input=session_key.encode(),capture_output=True,
                              check=True,env=dict(os.environ,DECEPTIONFIELD_CONFIG=str(target_config)))
    decision = json.loads(matched.stdout)
    assert decision["decision"] == "matched"
    duration = round(time.monotonic()-start,3)
    return {"status":"PASS local isolated fixture restore", "postgres_server_version":db_version,
            "tables_compared":len(baseline),"rows_compared":sum(v[0] for v in baseline.values()),
            "counts":{k:v[0] for k,v in baseline.items() if k.startswith("deceptionfield_") and v[0]},
            "sqlite_pending_rows":1,"config_and_secret_files_matched":len(members),
            "archive_bytes":sealed.stat().st_size,"archive_sha256":hashlib.sha256(sealed.read_bytes()).hexdigest(),
            "logged_out_cookie_http_status":int(rejected.stdout),"measured_decrypt_restore_reconcile_seconds":duration,"post_backup_gaps_observed":["sensor revocation and retirement","removed membership","completed external case","completed manager mutation","logged-out session"],
            "disposition":"Services stayed stopped. Test reconciled the synthetic decisions from an available independent source. No production anti-resurrection journal or HA failover demonstrated.",
            "fenced_gate_before_reconcile":report,"fenced_gate_after_reconcile":decision,"live_endpoints":0,"enterprise_RTO":None,"enterprise_RPO":None}


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin-config",type=Path,required=True)
    parser.add_argument("--pg-bin",type=Path,required=True)
    parser.add_argument("--private-lab",type=Path,required=True)
    print(json.dumps(run(parser.parse_args()),indent=2))
