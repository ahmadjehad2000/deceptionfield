from functools import lru_cache

from authlib.integrations.django_client import OAuth
from authlib.integrations.base_client.errors import OAuthError
from django.contrib.auth import get_user_model, login
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import redirect
from requests import RequestException
from joserfc.errors import JoseError

from . import access, destconfig, mfa, preferences
from . import config as install


def has_access(user):
    return bool(access.site_roles(user) or access.client_roles(user))


def client():
    """The OIDC client for the organization's single sign-on, rebuilt when its settings change."""
    cfg=install.section("organization")
    if not cfg:
        raise Http404
    return _client(repr(sorted(cfg.items())))


@lru_cache(maxsize=4)
def _client(_key):
    cfg=install.section("organization")
    issuer=cfg["issuer"].rstrip("/")
    if not issuer.startswith("https://"):
        raise ValueError("Organization issuer requires HTTPS")
    return OAuth().register("organization",client_id=cfg["client_id"],
        client_secret=destconfig.secret(cfg, "secret_file"),
        server_metadata_url=issuer+"/.well-known/openid-configuration",
        client_kwargs={"scope":"openid","code_challenge_method":"S256","timeout":5})


def start(request):
    try:
        return client().authorize_redirect(request,install.section("organization")["redirect_uri"])
    except (RequestException, OAuthError):
        return HttpResponse("Organization sign-in is unavailable.",status=503)


def callback(request):
    try:
        claims=client().authorize_access_token(request).get("userinfo",{})
    except (RequestException, OAuthError,JoseError,ValueError):
        raise PermissionDenied
    config=install.section("organization")
    if claims.get("iss") != config["issuer"]:
        raise PermissionDenied
    username=config.get("subjects",{}).get(claims.get("sub"))
    user=get_user_model().objects.filter(username=username,is_active=True).first() if username else None
    if not user or not has_access(user):
        raise PermissionDenied
    login(request,user)
    mfa.mark(request, "sso")  # The identity provider asked for its own second factor.
    return redirect(preferences.home(user))

