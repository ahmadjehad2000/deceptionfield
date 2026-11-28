"""Create and retire one synthetic Microsoft placement in an operator-approved sandbox.

Linux operator tool. Local receipt is a private single-writer journal. No discovery,
tenant setup, login attempts, anonymous access, or bulk deletion.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import quote, urlsplit
from uuid import UUID, uuid4

import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
ARM = "https://management.azure.com"
STORAGE = "https://storage.azure.com/"
KINDS = {
    "sharepoint": {"site_id", "drive_id", "folder_id", "sharepoint_host"},
    "blob": {"resource_group", "account", "container", "workspace"},
    "entra": {"domain"},
}
COMMON = {"kind", "tenant", "subscription", "sandbox", "owner"}


class Refused(Exception):
    """A prerequisite or observed value did not match the operator's choice."""


def require(ok, why):
    if not ok:
        raise Refused(why)


def guid(value):
    return str(UUID(value))


def plan(config):
    kind = config["kind"]
    require(kind in KINDS and set(config) == COMMON | KINDS[kind], "unexpected or missing sandbox fields")
    for name in ("tenant", "subscription"):
        require(config[name] == guid(config[name]), f"expected canonical {name} UUID")
    require(config["sandbox"] is True and isinstance(config["owner"], str) and 0 < len(config["owner"]) <= 120,
            "designate an authorized sandbox and owner")
    if kind == "sharepoint":
        require(config["site_id"] == guid(config["site_id"]), "expected canonical site UUID")
        for name in ("drive_id", "folder_id"):
            require(re.fullmatch(r"[A-Za-z0-9_!.-]{1,180}", config[name]), f"invalid {name}")
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]*\.sharepoint\.com", config["sharepoint_host"]),
                "expected your sandbox SharePoint Online hostname")
    if kind == "blob":
        guid(config["workspace"])
        require(re.fullmatch(r"[A-Za-z0-9_().-]{1,90}", config["resource_group"]), "invalid resource group")
        require(re.fullmatch(r"[a-z0-9]{3,24}", config["account"]), "invalid storage account")
        require(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61})[a-z0-9]", config["container"]), "invalid container")
    if kind == "entra":
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]*\.onmicrosoft\.com", config["domain"]),
                "use the sandbox tenant's managed initial domain")
    return {"format": 1, "phase": "planned", "marker": uuid4().hex, "config": config}


def asset_name(journal):
    return f"df-sandbox-{journal['marker']}.txt"


def content(journal):
    return ("Deceptionfield synthetic access-monitoring exercise\n"
            f"Reference {journal['marker']}\n").encode("ascii")


def az(*args):
    result = subprocess.run(["az", *args, "--only-show-errors", "-o", "json"], capture_output=True, timeout=45)
    require(result.returncode == 0, "Azure CLI authorization failed; verify the selected sandbox account")
    return json.loads(result.stdout)


class Provider:
    def __init__(self, journal):
        self.j = journal
        self.c = journal["config"]
        self.tokens = {}
        acct = az("account", "show", "--subscription", self.c["subscription"])
        require(acct["tenantId"] == self.c["tenant"] and acct["id"] == self.c["subscription"]
                and acct["environmentName"] == "AzureCloud", "wrong AzureCloud tenant or subscription")
        self.http = httpx.Client(timeout=20, follow_redirects=False, trust_env=False)

    def request(self, method, url, resource, expected, **kwargs):
        headers = dict(kwargs.pop("headers", {}))
        if resource:
            authorities = {ARM: urlsplit(ARM).netloc, STORAGE: f"{self.c.get('account', '')}.blob.core.windows.net",
                           "https://graph.microsoft.com/": "graph.microsoft.com"}
            require(urlsplit(url).scheme == "https" and urlsplit(url).netloc == authorities[resource],
                    "invalid token destination")
            if resource not in self.tokens:
                token = az("account", "get-access-token", "--subscription", self.c["subscription"],
                           "--resource", resource)
                require(token["tenant"] == self.c["tenant"], "wrong token tenant")
                self.tokens[resource] = token["accessToken"]
            headers["Authorization"] = "Bearer " + self.tokens[resource]
        response = self.http.request(method, url, headers=headers, **kwargs)
        require(response.status_code in expected, f"provider returned HTTP {response.status_code}; inspect scoped audit logs")
        return response

    def graph(self, method, path, expected=(200,), **kwargs):
        return self.request(method, GRAPH + path, "https://graph.microsoft.com/", expected, **kwargs)

    def arm_id(self):
        return (f"/subscriptions/{self.c['subscription']}/resourceGroups/{self.c['resource_group']}"
                f"/providers/Microsoft.Storage/storageAccounts/{self.c['account']}")

    def blob_url(self):
        return f"https://{self.c['account']}.blob.core.windows.net/{self.c['container']}/{asset_name(self.j)}"

    def preflight(self):
        kind = self.c["kind"]
        if kind == "sharepoint":
            folder = self.graph("GET", self.drive_item(self.c["folder_id"]),
                                params={"$select": "id,folder,sharepointIds,webUrl"}).json()
            ids = folder["sharepointIds"]
            require("folder" in folder and folder["id"] == self.c["folder_id"]
                    and guid(ids["siteId"]) == self.c["site_id"] and guid(ids["tenantId"]) == self.c["tenant"]
                    and urlsplit(folder["webUrl"]).hostname == self.c["sharepoint_host"], "sandbox folder mismatch")
        elif kind == "blob":
            arm_id = self.arm_id()
            acct = self.request("GET", ARM + arm_id, ARM, (200,), params={"api-version": "2023-05-01"}).json()
            props = acct["properties"]
            require(acct["id"].casefold() == arm_id.casefold() and props.get("allowBlobPublicAccess") is False
                    and props.get("publicNetworkAccess") == "Disabled"
                    and props.get("supportsHttpsTrafficOnly") is True, "storage account privacy preflight failed")
            url = self.blob_url().rsplit("/", 1)[0]
            resp = self.request("HEAD", url, STORAGE, (200,), params={"restype": "container"},
                                headers={"x-ms-version": "2023-11-03"})
            require(not resp.headers.get("x-ms-blob-public-access"), "container permits public access")

    def drive_item(self, item):
        return "/drives/" + quote(self.c["drive_id"], safe="") + "/items/" + quote(item, safe="")

    def create(self):
        kind = self.c["kind"]
        if kind == "sharepoint":
            name = asset_name(self.j)
            path = self.drive_item(self.c["folder_id"]) + f":/{name}:/createUploadSession"
            session = self.graph("POST", path, json={"item": {"@microsoft.graph.conflictBehavior": "fail",
                                                             "name": name}}).json()
            url = session["uploadUrl"]
            # Preauthenticated target. Keep the signed URL out of logs, state and redirect chains.
            target = urlsplit(url)
            require(target.scheme == "https" and target.netloc == self.c["sharepoint_host"],
                    "unapproved upload-session hostname; let the empty session expire")
            payload = content(self.j)
            resp = self.request("PUT", url, None, (201,), content=payload, headers={
                "Content-Range": f"bytes 0-{len(payload)-1}/{len(payload)}",
                "Content-Type": "application/octet-stream"})
            item = resp.json()
            require(item["name"] == name and item["parentReference"]["id"] == self.c["folder_id"],
                    "unexpected upload result")
            return {"id": item["id"], "etag": item["eTag"]}
        if kind == "blob":
            r = self.request("PUT", self.blob_url(), STORAGE, (201,), content=content(self.j), headers={
                "If-None-Match": "*", "x-ms-version": "2023-11-03", "x-ms-blob-type": "BlockBlob",
                "x-ms-meta-deceptionfield": self.j["marker"], "Content-Type": "text/plain"})
            return {"etag": r.headers["etag"]}
        alias = "df-decoy-" + self.j["marker"]
        upn = alias + "@" + self.c["domain"]
        user = self.graph("POST", "/users", (201,), json={
            "accountEnabled": False, "displayName": alias, "mailNickname": alias, "userPrincipalName": upn,
            "passwordProfile": {"password": secrets.token_urlsafe(36) + "aA1!", "forceChangePasswordNextSignIn": True},
        }).json()
        require(user["userPrincipalName"].casefold() == upn, "unexpected user identity")
        return {"id": guid(user["id"]), "upn": upn}

    def inspect(self, allow_absent=False):
        kind = self.c["kind"]
        target = self.j["target"]
        codes = (200, 404) if allow_absent else (200,)
        if kind == "sharepoint":
            r = self.graph("GET", self.drive_item(target["id"]), codes, params={
                "$select": "id,name,eTag,parentReference,sharepointIds,file,size"})
            if r.status_code == 404:
                return None
            item = r.json()
            ids = item["sharepointIds"]
            require(item["id"] == target["id"] and item["name"] == asset_name(self.j)
                    and item["eTag"] == target["etag"] and item["parentReference"]["id"] == self.c["folder_id"]
                    and guid(ids["tenantId"]) == self.c["tenant"] and guid(ids["siteId"]) == self.c["site_id"]
                    and "file" in item and item["size"] == len(content(self.j)), "SharePoint item changed")
            return {"site_id": guid(ids["siteId"]), "item_id": guid(ids["listItemUniqueId"])}
        if kind == "blob":
            r = self.request("HEAD", self.blob_url(), STORAGE, codes, headers={"x-ms-version": "2023-11-03"})
            if r.status_code == 404:
                return None
            require(r.headers["etag"] == target["etag"] and r.headers.get("x-ms-meta-deceptionfield") == self.j["marker"]
                    and int(r.headers["Content-Length"]) == len(content(self.j)), "blob changed")
            return {"resource_id": self.arm_id(), "blob_url": self.blob_url(), "workspace": self.c["workspace"]}
        path = "/users/" + guid(target["id"])
        r = self.graph("GET", path, codes, params={"$select":
            "id,userPrincipalName,displayName,accountEnabled,assignedLicenses,userType,onPremisesSyncEnabled"})
        if r.status_code == 404:
            return None
        user = r.json()
        require(guid(user["id"]) == target["id"] and user["displayName"] == "df-decoy-" + self.j["marker"]
                and user["userPrincipalName"].casefold() == target["upn"] and user["accountEnabled"] is False
                and user["assignedLicenses"] == [] and user["userType"] == "Member"
                and user.get("onPremisesSyncEnabled") is not True, "identity ownership or disabled/unlicensed state changed")
        for relationship in ("memberOf", "appRoleAssignments", "ownedObjects"):
            rows = self.graph("GET", path + "/" + relationship, params={"$select": "id"}).json()
            require(rows["value"] == [] and not rows.get("@odata.nextLink"), f"identity has {relationship}")
        return {"object_id": target["id"], "upn": target["upn"]}

    def remove(self):
        kind = self.c["kind"]
        target = self.j["target"]
        if kind == "sharepoint":
            self.graph("DELETE", self.drive_item(target["id"]), (204,), headers={"If-Match": target["etag"]})
        elif kind == "blob":
            self.request("DELETE", self.blob_url(), STORAGE, (202,), headers={
                "x-ms-version": "2023-11-03", "If-Match": target["etag"]})
        else:
            self.graph("DELETE", "/users/" + guid(target["id"]), (204,))


def save(path, data):
    temp = path.with_name(path.name + "." + uuid4().hex + ".tmp")
    with temp.open("x", encoding="utf8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def run(args):
    import fcntl
    os.umask(0o077)
    path = args.receipt
    require(path.parent.is_dir() and (path.parent.stat().st_mode & 0o077) == 0
            and path.parent.stat().st_uid == os.geteuid(), "use an operator-owned mode-0700 receipt directory")
    with path.with_suffix(path.suffix + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = json.loads(args.config.read_text())
        if args.command == "plan":
            require(not path.exists(), "receipt already exists; inspect its phase")
            j = plan(config)
            save(path, j)
        else:
            j = json.loads(path.read_text())
            require(j["format"] == 1 and j["config"] == config and re.fullmatch("[a-f0-9]{32}", j["marker"]),
                    "sandbox configuration or receipt changed")
            if args.command in ("create", "remove"):
                require(args.approve == j["marker"], "supply the exact planned marker with --approve")
            p = Provider(j)
            try:
                p.preflight()
                if args.command == "create":
                    if j["phase"] == "planned":
                        j["phase"] = "creating"
                        save(path, j)
                        j["target"] = p.create()
                        j["phase"] = "created"
                        save(path, j)
                    require(j["phase"] in ("created", "ready"), "create outcome uncertain or retired; operator reconciliation required")
                    j["binding"] = p.inspect()
                    j["phase"] = "ready"
                elif args.command == "inspect":
                    require(j["phase"] in ("created", "ready"), "no active target")
                    j["binding"] = p.inspect()
                elif j["phase"] != "retired":
                    require(j["phase"] in ("ready", "removing"), "verified target required for removal")
                    seen = p.inspect(allow_absent=j["phase"] == "removing")
                    if seen is not None:
                        require(seen == j["binding"], "ownership binding changed; removal stopped")
                        j["phase"] = "removing"
                        save(path, j)
                        p.remove()
                    require(p.inspect(allow_absent=True) is None, "await provider deletion readback; rerun remove")
                    j["phase"] = "retired"
                save(path, j)
            finally:
                p.http.close()
        print(json.dumps({"phase": j["phase"], "marker": j["marker"], "binding": j.get("binding")}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "create", "inspect", "remove"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--approve", help="exact marker from this journal")
    try:
        run(parser.parse_args())
    except Refused as exc:
        sys.exit(str(exc))
    except (OSError, KeyError, TypeError, ValueError, httpx.HTTPError, subprocess.SubprocessError):
        sys.exit("Sandbox action incomplete; inspect the receipt phase and provider audit log.")
