"""Local credential preparation. The generated runtime secret never enters the bootstrap exchange."""
import hashlib
import os
import secrets


def prepare(path, bootstrap):
    tag = hashlib.sha256(bootstrap.encode()).hexdigest()
    pending = path.with_name(path.name + ".pending-" + tag[:20])
    try:
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(secrets.token_hex(32))
            stream.flush()
            os.fsync(stream.fileno())
    token = pending.read_text("ascii").strip()
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise ValueError("Incomplete pending sensor key; reissue bootstrap")
    return pending, token


async def runtime_key(client, origin, path):
    original = path.read_text("ascii").strip()
    if not original.startswith("dfboot_"):
        return original
    pending, token = prepare(path, original)
    response = await client.post(origin + "/wire/bootstrap/", headers={"Authorization": "Bearer " + original},
                                 json={"credential_digest": hashlib.sha256(token.encode()).hexdigest()})
    # A lost exchange acknowledgment can leave the new key active already. Prove it before renaming.
    if response.status_code == 403:
        proof = await client.post(origin + "/wire/identity/", headers={"Authorization": "Bearer " + token})
        proof.raise_for_status()
    else:
        response.raise_for_status()
    if path.read_text("ascii").strip() != original:
        raise ValueError("Sensor bootstrap was replaced during enrollment")
    os.replace(pending, path)
    return token
