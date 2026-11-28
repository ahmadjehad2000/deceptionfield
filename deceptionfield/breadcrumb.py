"""Place or retire a synthetic text reference on this managed host (stdlib only)."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
from urllib.parse import urlsplit
from uuid import UUID


class PlacementError(Exception):
    pass


SCOPE = ("tenant", "site", "sensor", "placement", "owner", "audience", "location")
SCHEMA = """CREATE TABLE placements (
    placement_id TEXT NOT NULL, revision INTEGER NOT NULL, binding TEXT NOT NULL,
    filename TEXT NOT NULL, expires TEXT NOT NULL, digest TEXT NOT NULL, retired INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (placement_id, revision)
)"""
APP_ID = 0x44464231


def canonical_id(value):
    if str(UUID(value)) != value:
        raise PlacementError("Use a canonical lowercase placement UUID.")
    return value


def checked_dir(value):
    path = Path(value).absolute()
    if os.name == "nt" and path.drive.startswith("\\\\"):
        raise PlacementError("Use a local filesystem.")
    if ".." in path.parts:
        raise PlacementError("Use a direct existing directory.")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PlacementError("Linked or redirected directory rejected.")
    return path


def windows_acl(root, state):
    # Fixed PowerShell source. Paths are data in the environment, never commands.
    program = r"""
$ErrorActionPreference = 'Stop'
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$trusted = @($owner, 'S-1-5-18', 'S-1-5-32-544')
foreach ($p in @($env:DF_LURE_ROOT,$env:DF_LURE_STATE)) {
    $acl = [IO.Directory]::GetAccessControl($p)
    $sid = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sid).Value -notin $trusted) { exit 2 }
    foreach ($rule in $acl.GetAccessRules($true,$true,$sid)) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $trusted -or $rule.IdentityReference.Value -eq 'S-1-3-4') { continue }
        $mask = 0x500D0156
        if ($p -eq $env:DF_LURE_STATE) { $mask = $mask -bor 1 }
        if (([int]$rule.FileSystemRights -band $mask) -ne 0) { exit 2 }
    }
}
"""
    executable = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    env = dict(os.environ, DF_LURE_ROOT=str(root), DF_LURE_STATE=str(state))
    response = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-Command", program],
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    if response.returncode:
        raise PlacementError("Use operator-owned directories with restricted Windows ACLs.")


def regular(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PlacementError("Path is occupied by a link or nonregular file.")
    return True


def file_digest(path):
    with path.open("rb") as file:
        data = file.read(8193)
    if len(data) > 8192:
        raise PlacementError("Placement content exceeds the bounded document size.")
    return sha256(data).hexdigest()


def plan_data(plan, approved_origin, root):
    required = {*SCOPE, "id", "revision", "filename", "title", "url", "expires"}
    if not isinstance(plan, dict) or set(plan) != required:
        raise PlacementError("Unexpected or missing deployment-plan field.")
    canonical_id(plan["id"])
    if type(plan["revision"]) is not int or not 1 <= plan["revision"] <= 2147483647:
        raise PlacementError("Invalid revision.")
    for field in (*SCOPE, "title"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,95}", plan[field]):
            raise PlacementError("Invalid placement or display field.")
    filename = plan["filename"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,79}\.txt",filename) or Path(filename).stem.upper() in {
            "CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}:
        raise PlacementError("Choose a new, simple .txt filename.")
    url = urlsplit(plan["url"])
    origin = urlsplit(approved_origin)
    if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password or
            not re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]{1,5})?", origin.netloc) or
            origin.path not in ("", "/") or origin.query or origin.fragment or
            url.scheme != "https" or url.netloc.lower() != origin.netloc.lower() or
            url.query or url.fragment or not re.fullmatch(r"/[A-Za-z0-9/_-]{1,255}",url.path) or
            not re.fullmatch(r"https://[A-Za-z0-9.:-]+/[A-Za-z0-9/_-]+",plan["url"])):
        raise PlacementError("URL must be a plain HTTPS path on the approved decoy origin.")
    expires = datetime.fromisoformat(plan["expires"])
    if expires.utcoffset() is None or expires <= datetime.now(timezone.utc):
        raise PlacementError("Deployment requires an unexpired reference.")
    contents = f"{plan['title']}\r\n\r\nReference copy\r\n{plan['url']}\r\n".encode("ascii")
    identity = dict((field,plan[field]) for field in SCOPE)
    attrs = root.stat()
    identity.update(root=str(root), device=str(attrs.st_dev), directory_id=str(attrs.st_ino))
    return json.dumps(identity,sort_keys=True), contents, expires.astimezone(timezone.utc).isoformat()


@contextmanager
def writer(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def database(state):
    path = state / "deceptionfield-placements-v1.sqlite3"
    if not regular(path):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
    db = sqlite3.connect(path,timeout=10,isolation_level=None)
    try:
        db.execute("PRAGMA synchronous=FULL")
        with writer(db):
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            if app_id == 0 and not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                db.execute(SCHEMA)
                db.execute(f"PRAGMA application_id={APP_ID}")
            elif app_id != APP_ID:
                raise PlacementError("Unrecognized local state database.")
        db.row_factory = sqlite3.Row
        return db
    except BaseException:
        db.close()
        raise


def prepare(db, plan, binding, digest, expires, target):
    uid, revision = plan["id"], plan["revision"]
    with writer(db):
        prior = db.execute("SELECT * FROM placements WHERE placement_id=? ORDER BY revision DESC LIMIT 1",(uid,)).fetchone()
        if prior:
            if prior["binding"] != binding or prior["revision"] > revision:
                raise PlacementError("Placement binding differs or the revision was superseded.")
            if prior["revision"] == revision:
                if (prior["retired"] or prior["filename"] != plan["filename"] or prior["digest"] != digest
                        or prior["expires"] != expires):
                    raise PlacementError("This revision is retired or differs from the recorded plan.")
                return
        if regular(target):
            raise PlacementError("Filename already exists. No ownership record or file changed.")
        db.execute("INSERT INTO placements(placement_id,revision,binding,filename,digest,expires) VALUES (?,?,?,?,?,?)",
                   (uid,revision,binding,plan["filename"],digest,expires))


def ensure_anchor(anchor, content):
    # The state directory and SQLite writer lock exclusively own these two names.
    stage = anchor.with_suffix(".stage")
    if regular(stage):
        # A killed writer can leave an unpublished prefix. Reject alien staging bytes.
        with stage.open("rb") as file:
            partial = file.read(8193)
        if not content.startswith(partial):
            raise PlacementError("Unrecognized staging data. Existing file preserved.")
        stage.unlink()
    if regular(anchor):
        return
    with stage.open("xb") as temp:
        if os.name == "posix":
            os.fchmod(temp.fileno(), 0o444)
        temp.write(content)
        temp.flush()
        os.fsync(temp.fileno())
    os.link(stage, anchor)
    stage.unlink()


def verify(target, anchor, digest):
    # The private hard link binds the exact file identity across subsequent processes.
    if not regular(anchor) or not os.path.samefile(target, anchor) or file_digest(anchor) != digest:
        raise PlacementError("Ownership or content changed. Existing file preserved.")


def perform(root, state, action, *, plan=None, origin=None, uid=None, revision=None):
    root, state = checked_dir(root), checked_dir(state)
    if root == state or root in state.parents or state in root.parents or root.stat().st_dev != state.stat().st_dev:
        raise PlacementError("Use separate, non-nested local directories on the same filesystem.")
    if os.name == "nt":
        windows_acl(root, state)
    if os.name == "posix":
        if state.stat().st_uid != os.geteuid() or state.stat().st_mode & 0o077:
            raise PlacementError("The state directory must be owned by this account with mode 0700.")
        if root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o022:
            raise PlacementError("Only the owner may write the deployment directory.")
    if action == "install":
        binding, contents, expires = plan_data(plan,origin,root)
        uid, revision = plan["id"], plan["revision"]
    else:
        canonical_id(uid)
    db = database(state)
    try:
        if action == "install":
            prepare(db,plan,binding,sha256(contents).hexdigest(),expires,root / plan["filename"])
        with writer(db):
            row = db.execute("SELECT * FROM placements WHERE placement_id=? AND revision=?",(uid,revision)).fetchone()
            if row is None:
                raise PlacementError("No ownership record for this placement revision.")
            binding = json.loads(row["binding"])
            info = root.stat()
            if (binding["root"], binding["device"], binding["directory_id"]) != (str(root),str(info.st_dev),str(info.st_ino)):
                raise PlacementError("Deployment directory identity changed.")
            anchor = state / f"{uid}-{revision}.owned"
            target = root / row["filename"]
            if action == "install":
                newest = db.execute("SELECT MAX(revision) FROM placements WHERE placement_id=?", (uid,)).fetchone()[0]
                if row["retired"] or newest != revision:
                    raise PlacementError("Revision superseded or retired during deployment.")
                if not regular(target):
                    ensure_anchor(anchor, contents)
                    if file_digest(anchor) != row["digest"]:
                        raise PlacementError("Source content differs from the recorded plan.")
                    os.link(anchor,target)
                verify(target,anchor,row["digest"])
                outcome = "present"
            elif row["retired"] == 1:
                # A later revision or customer may now occupy the filename.
                outcome = "retired"
            elif action == "inspect" and row["retired"] == 2:
                outcome = "retiring"
            elif action == "inspect":
                if regular(target):
                    verify(target,anchor,row["digest"])
                    outcome = "present"
                else:
                    outcome = "missing"
            elif action == "remove":
                if regular(target):
                    verify(target,anchor,row["digest"])
                if row["retired"] != 2:
                    # Keep retirement intent if the process stops between filesystem operations.
                    db.execute("UPDATE placements SET retired=2 WHERE placement_id=? AND revision=?",(uid,revision))
                    db.commit()
                    db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT retired FROM placements WHERE placement_id=? AND revision=?", (uid,revision)).fetchone()[0] != 1:
                    if regular(target):
                        verify(target,anchor,row["digest"])
                        target.unlink()
                    if regular(anchor):
                        anchor.unlink()
                    stage = anchor.with_suffix(".stage")
                    if regular(stage):
                        # Only unpublished staging inside this placement's protected state.
                        stage.unlink()
                    db.execute("UPDATE placements SET retired=1 WHERE placement_id=? AND revision=?",(uid,revision))
                outcome = "retired"
            else:
                raise PlacementError("Unknown operation.")
            now = datetime.now(timezone.utc)
            return {**{field:binding[field] for field in SCOPE}, "placement_id":uid,"revision":revision,
                    "filename":row["filename"],"sha256":row["digest"],"at":now.isoformat(),"expires":row["expires"],
                    "result":outcome,"document_present_and_valid":outcome == "present" and now < datetime.fromisoformat(row["expires"])}
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--state", type=Path,required=True)
    commands = parser.add_subparsers(dest="action",required=True)
    install = commands.add_parser("install")
    install.add_argument("--plan", type=Path,required=True)
    install.add_argument("--origin", required=True)
    for verb in ("inspect","remove"):
        action = commands.add_parser(verb)
        action.add_argument("--id",required=True)
        action.add_argument("--revision",type=int,required=True)
    args = parser.parse_args()
    try:
        if args.action == "install":
            with args.plan.open("rb") as stream:
                payload = stream.read(8193)
            if len(payload)>8192:
                raise PlacementError("Plan exceeds 8 KiB.")
            result = perform(args.directory,args.state,args.action,plan=json.loads(payload),origin=args.origin)
        else:
            result = perform(args.directory,args.state,args.action,uid=args.id,revision=args.revision)
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error, PlacementError, RecursionError, subprocess.TimeoutExpired) as exc:
        reason = str(exc) if isinstance(exc, PlacementError) else type(exc).__name__
        print(json.dumps({"result":"failed","reason":reason}),file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
