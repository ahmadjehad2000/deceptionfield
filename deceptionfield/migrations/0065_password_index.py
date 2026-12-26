"""An index for the question every sign-in asks (services.sprayed), and an incident of a provider's log that names an
account but no address keeps the account."""
from django.db import migrations, models
from django.db.models.fields.json import KeyTransform


def forget_accounts(apps, schema_editor):
    """Backwards only: the constraint of before allows no user beside a network source."""
    apps.get_model("deceptionfield", "Incident").objects.filter(source_kind="peer").exclude(source_user="").update(source_user="")


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0064_approvals_and_rollout")]

    operations = [
        migrations.AddIndex(
            model_name="observation",
            index=models.Index(
                KeyTransform("password_digest", KeyTransform("credential", "detail")), models.F("observed"),
                condition=models.Q(("detail__credential__password_digest__isnull", False)),
                name="df_observation_password")),
        migrations.RemoveConstraint(model_name="incident", name="incident_peer_has_no_user"),
        migrations.AddConstraint(
            model_name="incident",
            constraint=models.CheckConstraint(
                condition=models.Q(models.Q(("source_kind", "peer"), _negated=True), ("source_user", ""), ("source", "0.0.0.0"),
                                   _connector="OR"),
                name="incident_peer_has_no_user")),
        migrations.RunPython(migrations.RunPython.noop, forget_accounts, elidable=True),
    ]
