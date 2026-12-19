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
