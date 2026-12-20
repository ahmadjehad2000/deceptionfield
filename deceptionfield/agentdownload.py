"""Agent binaries built into the image, served by fixed name from settings.AGENT_DIR."""
from django.conf import settings
from django.http import FileResponse, Http404
from django.views.decorators.http import require_http_methods

BINARIES = frozenset({
    "deceptionfield-agent-windows-amd64.exe",
    "deceptionfield-agent-linux-amd64",
    "deceptionfield-agent-linux-arm64",
    "deceptionfield-agent-darwin-arm64",
    "deceptionfield-agent-darwin-amd64",
})
NAMES = BINARIES | {"SHA256SUMS", "SHA256SUMS.sig", "VERSION"}  # The signature only once a release key is published.


def checksums():
    """Map of binary name to sha256 hex from SHA256SUMS, or None unless all five binaries are listed."""
    try:
        text = (settings.AGENT_DIR / "SHA256SUMS").read_text("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    found = {}
    for line in text.splitlines():
        digest, _, name = line.strip().partition("  ")
        name = name.lstrip("*")  # sha256sum marks binary mode with a leading asterisk.
        if name in BINARIES and len(digest) == 64:
            found[name] = digest.lower()
    return found if found.keys() == BINARIES else None


@require_http_methods(["GET", "HEAD"])
def download(request, name):
    if name not in NAMES:  # Checked before the filesystem is touched.
        raise Http404
    try:
        handle = (settings.AGENT_DIR / name).open("rb")
    except OSError:
        raise Http404
    kind = "text/plain; charset=utf-8" if name in ("SHA256SUMS", "VERSION") else "application/octet-stream"
    response = FileResponse(handle, content_type=kind)
    response["Cache-Control"] = "no-store"
    return response
