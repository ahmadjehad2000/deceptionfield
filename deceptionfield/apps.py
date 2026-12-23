from django.apps import AppConfig
from django.core import checks


class DeceptionfieldConfig(AppConfig):
    name = "deceptionfield"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        checks.register(bundled_packs)
        from django.contrib.auth.signals import user_logged_out

        from . import devices
        user_logged_out.connect(lambda sender, request, user, **_: devices.forget(request), weak=False, dispatch_uid="devices")


def bundled_packs(app_configs, **kwargs):
    """The playbook packs in data/packs must all be valid (packs.catalogue): `deceptionfield check` and every
    management command report a broken one before anything runs."""
    from . import packs
    try:
        packs.catalogue()
    except packs.Invalid as error:
        return [checks.Error(str(error)[:500], id="deceptionfield.E001")]
    return []
