from functools import lru_cache
from urllib.parse import urlsplit

from authlib.integrations.django_client import OAuth
from authlib.integrations.base_client.errors import OAuthError
from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import redirect
from requests import RequestException
from joserfc.errors import JoseError


@lru_cache
def client():
    cfg=settings.CONFIG.get("organization")
    if not cfg:
        raise Http404
    issuer=cfg["issuer"].rstrip("/")
    for address in (issuer, cfg["redirect_uri"]):
        uri = urlsplit(address)
        if (uri.scheme != "https" or not uri.hostname or uri.username is not None or uri.password is not None
                or uri.query or uri.fragment):
            raise ValueError("Organization issuer and redirect require fixed HTTPS URLs")

    return OAuth().register("organization",client_id=cfg["client_id"],
        client_secret=(settings.CONFIG_PATH.parent/cfg["secret_file"]).read_text().strip(),
        server_metadata_url=issuer+"/.well-known/openid-configuration",
        client_kwargs={"scope":"openid","code_challenge_method":"S256","timeout":5})


def start(request):
    try:
        return client().authorize_redirect(request,settings.CONFIG["organization"]["redirect_uri"])
    except (RequestException, OAuthError):
        return HttpResponse("Organization sign-in is unavailable.",status=503)


def callback(request):
    try:
        claims=client().authorize_access_token(request).get("userinfo",{})
    except (RequestException, OAuthError,JoseError,ValueError):
        raise PermissionDenied
    config=settings.CONFIG["organization"]
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    authorized_party = claims.get("azp")
    if (claims.get("iss") != config["issuer"] or config["client_id"] not in audiences
            or (len(audiences) > 1 or authorized_party is not None) and authorized_party != config["client_id"]):
        raise PermissionDenied
    username=config.get("subjects",{}).get(claims.get("sub"))
    user=get_user_model().objects.filter(username=username,is_active=True).first() if username else None
    if not user or not user.membership_set.exists():
        raise PermissionDenied
    login(request,user)
    return redirect("home")

