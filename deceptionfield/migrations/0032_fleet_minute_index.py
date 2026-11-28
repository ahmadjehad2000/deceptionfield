from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0031_microsoft_placements")]

    operations = [
        migrations.RenameIndex(
            model_name="fleetsample",
            old_name="deceptionfield_f_minute_cd6744_idx",
            new_name="deceptionfi_minute_05f522_idx",
        ),
    ]
