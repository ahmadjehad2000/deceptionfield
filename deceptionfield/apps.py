from django.apps import AppConfig


class DeceptionfieldConfig(AppConfig):
    name = "deceptionfield"
    label = "rusefield"  # kept so 1.x migrations, tables and content types stay valid
    default_auto_field = "django.db.models.BigAutoField"
