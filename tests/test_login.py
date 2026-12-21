def test_login_page_renders(client, db):
    response = client.get("/login/")
    assert response.status_code == 200
    assert 'name="username"' in response.content.decode()


def test_login_page_points_at_setup_only_while_no_administrator_exists(client, django_user_model):
    from deceptionfield.models import Organization, OrgMembership

    assert 'href="/app/setup"' in client.get("/login/").content.decode()
    organization = Organization.objects.get_or_create(pk="default")[0]
    organization.branding = {"display_name": "Northwind Security"}
    organization.save()
    OrgMembership.objects.create(organization=organization, user=django_user_model.objects.create_user("root"), role="mssp_admin")
    page = client.get("/login/").content.decode()
    assert 'href="/app/setup"' not in page
    assert "Sign in to Northwind Security" in page
    # A refused sign-in says so in words of its own, once.
    refused = client.post("/login/", {"username": "root", "password": "wrong"}).content.decode()
    assert refused.count('role="alert"') == 1 and "do not match an account" in refused


def test_password_guessing_is_throttled_per_name_and_per_address(client, django_user_model, settings):
    """API-663: ten wrong passwords for one name from one address lock that pair for 15 minutes, a right one included;
    another address is unaffected, so nobody can lock the account itself. Thirty from one address lock it."""
    from datetime import timedelta

    from django.test import Client
    from django.utils import timezone

    from deceptionfield import throttle
    from deceptionfield.models import AuditEvent, SignInFailure

    django_user_model.objects.create_user("ana", password="correct horse battery")
    for _ in range(throttle.PER_NAME):
        assert client.post("/login/", {"username": "ana", "password": "wrong"}).status_code == 200
    locked = client.post("/login/", {"username": "ana", "password": "correct horse battery"})
    assert locked.status_code == 429 and "Too many failed sign-ins" in locked.content.decode()
    assert AuditEvent.objects.filter(action="signin.lockout", target_id="127.0.0.1").count() == 1
    elsewhere = Client(REMOTE_ADDR="198.51.100.7")
    assert elsewhere.post("/login/", {"username": "ana", "password": "correct horse battery"}).status_code == 302
    SignInFailure.objects.update(locked_until=timezone.now() - timedelta(seconds=1))  # 15 minutes later.
    assert client.post("/login/", {"username": "ana", "password": "correct horse battery"}).status_code == 302

    spray = Client(REMOTE_ADDR="203.0.113.9")
    for n in range(throttle.PER_ADDRESS):
        spray.post("/login/", {"username": f"user{n % 9}", "password": "wrong"})
    assert spray.post("/login/", {"username": "ana", "password": "correct horse battery"}).status_code == 429


def test_a_right_password_clears_the_count_for_that_name(client, django_user_model):
    from deceptionfield import throttle
    from deceptionfield.models import SignInFailure

    django_user_model.objects.create_user("ana", password="correct horse battery")
    for _ in range(throttle.PER_NAME - 1):
        client.post("/login/", {"username": "ana", "password": "wrong"})
    assert client.post("/login/", {"username": "ana", "password": "correct horse battery"}).status_code == 302
    assert not SignInFailure.objects.filter(key__startswith="name:").exists()


def test_behind_a_trusted_proxy_the_forwarded_address_is_counted(client, django_user_model, settings):
    from django.test import Client

    from deceptionfield import throttle

    settings.BUILTIN_PROXIES = ["10.0.0.2"]
    django_user_model.objects.create_user("ana", password="correct horse battery")
    proxy = Client(REMOTE_ADDR="10.0.0.2")
    for _ in range(throttle.PER_NAME):
        proxy.post("/login/", {"username": "ana", "password": "wrong"}, HTTP_X_FORWARDED_FOR="192.0.2.5")
    assert proxy.post("/login/", {"username": "ana", "password": "correct horse battery"},
                      HTTP_X_FORWARDED_FOR="192.0.2.5").status_code == 429
    assert proxy.post("/login/", {"username": "ana", "password": "correct horse battery"},
                      HTTP_X_FORWARDED_FOR="192.0.2.6").status_code == 302  # Another person behind the same proxy.
