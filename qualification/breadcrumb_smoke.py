"""Use host-native temporary storage and the actual portable deployment artifact."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from uuid import uuid4


def run(artifact):
    passed = []
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        root, state = base/"lures", base/"private"
        root.mkdir(mode=0o750)
        state.mkdir(mode=0o700)
        if os.name == "nt":
            # Isolate just these freshly created test directories from inherited workstation ACLs.
            program = r"""
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User
foreach ($dir in @($env:DF_TEST_ROOT,$env:DF_TEST_STATE)) {
    $acl=[IO.Directory]::GetAccessControl($dir)
    $acl.SetAccessRuleProtection($true,$false)
    $rule=[Security.AccessControl.FileSystemAccessRule]::new($me,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
    [IO.Directory]::SetAccessControl($dir,$acl)
}
"""
            shell = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
            subprocess.run([str(shell),"-NoProfile","-NonInteractive","-Command",program],
                env=dict(os.environ, DF_TEST_ROOT=str(root), DF_TEST_STATE=str(state)), check=True)
        plan_file = base/"plan.json"
        uid = str(uuid4())
        plan = dict(id=uid, revision=1, tenant="lab", site="test", sensor="lab-http", placement="inventory",
                    owner="Lab records", audience="restricted", location="Records room", filename="Inventory register.txt",
                    title="Inventory register", url="https://decoy.example.invalid/docs/"+uuid4().hex,
                    expires=(datetime.now(timezone.utc)+timedelta(days=1)).isoformat())
        command = [sys.executable, str(artifact), "--directory", str(root), "--state", str(state)]
        def invoke(action, revision=1, success=True, custom=None):
            if action == "install":
                plan_file.write_text(json.dumps(custom or plan))
                args = ["--plan",str(plan_file),"--origin","https://decoy.example.invalid"]
            else:
                args = ["--id",uid,"--revision",str(revision)]
            response = subprocess.run([*command,action,*args],capture_output=True,text=True)
            assert (response.returncode == 0) == success,(action,response.stderr)
            result = json.loads(response.stdout if success else response.stderr)
            assert plan["url"] not in str(result)
            return result
        target = root/plan["filename"]
        target.write_text("customer file")
        invoke("install",success=False)
        assert target.read_text() == "customer file"
        target.rename(root/"keep.txt")
        passed.append("initial collision protected")
        for invalid in (dict(filename="../outside.txt"),dict(filename="NUL.txt"),dict(url="https://other.example.invalid/item"),
                        dict(expires="2000-01-01T00:00:00+00:00")):
            invoke("install",success=False,custom=plan|invalid)
        passed.append("invalid path, origin, device and expired plan denied")
        first = invoke("install")
        assert first["document_present_and_valid"] and plan["url"] in target.read_text()
        assert invoke("inspect")["sha256"] == invoke("install")["sha256"] == first["sha256"]
        assert hashlib.sha256(target.read_bytes()).hexdigest() == first["sha256"]
        passed.append("installed, repeated and digest read back")
        for change in (dict(owner="Other"),dict(tenant="other"),dict(title="Changed title"),dict(revision=2,location="Other")):
            invoke("install",success=False,custom=plan|change)
        passed.append("immutable binding and revision")
        duplicate = root/"replacement.txt"
        duplicate.write_bytes(target.read_bytes())
        original = root/"saved-owned.txt"
        target.rename(original)
        duplicate.rename(target)
        invoke("remove",success=False)
        assert target.read_bytes() == original.read_bytes()
        target.rename(root/"keep-replacement.txt")
        original.rename(target)
        if os.name == "posix":
            original_mode = target.stat().st_mode
            target.chmod(0o600)
        original_bytes = target.read_bytes()
        target.write_text("edited by customer")
        invoke("remove",success=False)
        assert target.read_text()=="edited by customer"
        target.write_bytes(original_bytes)
        if os.name == "posix":
            target.chmod(original_mode)
        passed.append("same bytes on unrelated inode and edited owned file preserved")
        rotated = plan|dict(revision=2,filename="Inventory edition.txt",url="https://decoy.example.invalid/docs/"+uuid4().hex)
        second = invoke("install",custom=rotated)
        assert first["sha256"] != second["sha256"]
        invoke("install",success=False)
        invoke("remove")
        assert not target.exists() and (root/rotated["filename"]).exists()
        target.write_text("new customer artifact")
        assert invoke("remove")["result"] == "retired"
        assert target.read_text() == "new customer artifact"
        invoke("remove",revision=2)
        invoke("install",success=False,custom=rotated)
        assert invoke("inspect",revision=2)["result"] == "retired"
        assert (root/"keep.txt").read_text() == "customer file"
        assert not (root/rotated["filename"]).exists() and not list(state.glob("*.owned"))
        passed.append("rotation, retirement, repeat cleanup and unrelated file preservation")
    return {"os":platform.platform(),"python":platform.python_version(),
            "artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest(),"passed":passed}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact",type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.artifact.resolve()),indent=2))
