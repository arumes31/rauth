# Pass the official PostgreSQL 18.7 trixie multi-arch digest (OpenSSL 3.5: X25519MLKEM768). No floating base.
ARG POSTGRES_IMAGE=postgres:18.7-trixie@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
FROM ${POSTGRES_IMAGE}
USER root
# gosu only serves the upstream entrypoint, which this image replaces.
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/* /usr/local/bin/gosu \
    && python3 -m venv /opt/patroni
COPY requirements.lock /tmp/patroni-requirements.lock
RUN /opt/patroni/bin/pip install --no-cache-dir --require-hashes -r /tmp/patroni-requirements.lock \
    && rm /tmp/patroni-requirements.lock
RUN /opt/patroni/bin/patroni --version && postgres --version && pg_basebackup --version && pg_verifybackup --version && pg_waldump --version \
    && /opt/patroni/bin/python -c "import patroni.dcs.etcd3, psycopg, cryptography"
# Python 3.13 keeps VERIFY_X509_STRICT: every cluster certificate carries key identifiers.
RUN install -d -m 0755 /usr/local/lib/rauth
COPY --chmod=0444 entrypoint.py archive.py pki_renew.py backup.py /usr/local/lib/rauth/
USER 999:999
RUN /opt/patroni/bin/python -c "import runpy; runpy.run_path('/usr/local/lib/rauth/entrypoint.py'); runpy.run_path('/usr/local/lib/rauth/archive.py'); runpy.run_path('/usr/local/lib/rauth/pki_renew.py'); runpy.run_path('/usr/local/lib/rauth/backup.py')"
ENTRYPOINT ["/opt/patroni/bin/python", "/usr/local/lib/rauth/entrypoint.py"]
