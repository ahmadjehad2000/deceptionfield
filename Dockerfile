FROM postgres:16.16-alpine3.24@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d AS database
RUN apk add --no-cache libxml2=2.13.9-r5 su-exec=0.3-r0 \
    && rm /usr/local/bin/gosu /usr/local/bin/su-exec \
    && test -x /sbin/su-exec \
    && grep -Fq 'exec gosu postgres' /usr/local/bin/docker-entrypoint.sh \
    && sed -i 's|exec gosu postgres|exec /sbin/su-exec postgres|' /usr/local/bin/docker-entrypoint.sh
# Refuse a physical data directory from the previously supported glibc image.
COPY --chmod=755 <<'SH' /usr/local/bin/df-postgres-entrypoint
#!/bin/sh
set -eu
if [ "${1:-}" = postgres ] || [ "${1#-}" != "$1" ]; then
    if [ -e "$PGDATA/PG_VERSION" ] && [ "$(cat "$PGDATA/DF_ALPINE_PROFILE" 2>/dev/null || true)" != "16-musl-3.24" ]; then
        echo "Existing database has no matching 16-musl-3.24 profile. Restore a logical backup into a separate new volume." >&2
        exit 78
    fi
fi
exec /usr/local/bin/docker-entrypoint.sh "$@"
SH
COPY --chmod=755 <<'SH' /docker-entrypoint-initdb.d/00-record-runtime.sh
#!/bin/sh
set -eu
printf '%s\n' '16-musl-3.24' > "$PGDATA/DF_ALPINE_PROFILE"
SH
ENTRYPOINT ["/usr/local/bin/df-postgres-entrypoint"]
CMD ["postgres"]

FROM ghcr.io/astral-sh/uv:0.9.13@sha256:f07d1bf7b1fb4b983eed2b31320e25a2a76625bdf83d5ff0208fe105d4d8d2f5 AS tooling
FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS python-base
RUN apk add --no-cache krb5-libs=1.22.3-r0

FROM python-base AS build
COPY --from=tooling /uv /usr/local/bin/uv
WORKDIR /opt/app
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY deceptionfield ./deceptionfield
RUN uv sync --locked --no-dev --no-editable

FROM python-base AS manager
COPY --from=build /opt/app/.venv /opt/app/.venv
RUN addgroup -S -g 10001 rf && adduser -S -D -u 10001 -G rf -h /home/rf rf
ENV PATH="/opt/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
USER rf
WORKDIR /home/rf
ENTRYPOINT ["deceptionfield"]
