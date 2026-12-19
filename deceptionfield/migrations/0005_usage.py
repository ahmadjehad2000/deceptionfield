from django.db import migrations, models
import django.db.models.deletion


# Hold writers until the initial snapshot and triggers commit together.
FORWARD = """
LOCK TABLE rusefield_observation IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO rusefield_sensorusage(sensor_id, retained)
SELECT sensor_id, count(*) FROM rusefield_observation GROUP BY sensor_id;

CREATE FUNCTION rf_usage_added() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO rusefield_sensorusage AS u (sensor_id, retained)
  SELECT sensor_id, count(*) FROM added GROUP BY sensor_id ORDER BY sensor_id
  ON CONFLICT (sensor_id) DO UPDATE SET retained = u.retained + excluded.retained;
  RETURN NULL;
END $$;
CREATE TRIGGER rf_usage_added AFTER INSERT ON rusefield_observation
REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION rf_usage_added();

CREATE FUNCTION rf_usage_removed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE rusefield_sensorusage u SET retained = u.retained - counts.n
  FROM (SELECT sensor_id, count(*) n FROM removed GROUP BY sensor_id) counts
  WHERE u.sensor_id = counts.sensor_id;
  RETURN NULL;
END $$;
CREATE TRIGGER rf_usage_removed AFTER DELETE ON rusefield_observation
REFERENCING OLD TABLE AS removed FOR EACH STATEMENT EXECUTE FUNCTION rf_usage_removed();

CREATE FUNCTION rf_usage_moved() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  UPDATE rusefield_sensorusage SET retained = retained - 1 WHERE sensor_id = OLD.sensor_id;
  INSERT INTO rusefield_sensorusage AS u (sensor_id, retained) VALUES (NEW.sensor_id, 1)
  ON CONFLICT (sensor_id) DO UPDATE SET retained = u.retained + 1;
  RETURN NULL;
END $$;
CREATE TRIGGER rf_usage_moved AFTER UPDATE OF sensor_id ON rusefield_observation
FOR EACH ROW WHEN (OLD.sensor_id IS DISTINCT FROM NEW.sensor_id) EXECUTE FUNCTION rf_usage_moved();

CREATE FUNCTION rf_usage_cleared() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM rusefield_sensorusage;
  RETURN NULL;
END $$;
CREATE TRIGGER rf_usage_cleared AFTER TRUNCATE ON rusefield_observation
FOR EACH STATEMENT EXECUTE FUNCTION rf_usage_cleared();
"""

REVERSE = "\n".join(
    f"DROP TRIGGER {name} ON rusefield_observation; DROP FUNCTION {name}();"
    for name in ("rf_usage_added", "rf_usage_removed", "rf_usage_moved", "rf_usage_cleared")
)


class Migration(migrations.Migration):
    dependencies = [("rusefield", "0004_replay")]
    operations = [
        migrations.CreateModel(name="SensorUsage", fields=[
            ("sensor", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE,
                                           primary_key=True, serialize=False, to="rusefield.sensor")),
            ("retained", models.PositiveBigIntegerField()),
        ]),
        migrations.RunSQL(FORWARD, REVERSE),
        migrations.AddIndex(model_name="delivery", index=models.Index(
            fields=["destination", "due", "id"], name="rf_delivery_ready",
            condition=models.Q(state__in=["queued", "delayed", "leased"]))),
    ]
