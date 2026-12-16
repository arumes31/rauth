# Pass the official PostgreSQL 18.6 trixie multi-arch digest (OpenSSL 3.5: X25519MLKEM768). No floating base.
ARG POSTGRES_IMAGE=postgres:18.6-trixie@sha256:e3d24f6906d0760bf4da0dae872415391ededefad23fd471c47dc53b0ddf3c42
FROM ${POSTGRES_IMAGE}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/patroni
COPY requirements.lock /tmp/patroni-requirements.lock
RUN /opt/patroni/bin/pip install --no-cache-dir --require-hashes -r /tmp/patroni-requirements.lock \
    && rm /tmp/patroni-requirements.lock
RUN /opt/patroni/bin/patroni --version && postgres --version && pg_basebackup --version && pg_verifybackup --version && pg_waldump --version \
    && /opt/patroni/bin/python -c "import patroni.dcs.etcd3, psycopg, cryptography"
# Python 3.13 rejects the cluster's leaves (no Authority Key Identifier); see rauth_x509_compat.py.
COPY rauth_x509_compat.py rauth-x509-compat.pth /tmp/x509-compat/
RUN sp="$(/opt/patroni/bin/python -c 'import site; print(site.getsitepackages()[0])')" \
    && install -m 0444 /tmp/x509-compat/rauth_x509_compat.py /tmp/x509-compat/rauth-x509-compat.pth "$sp"/ \
    && rm -rf /tmp/x509-compat \
    && /opt/patroni/bin/python -c "import ssl, urllib3.util.ssl_ as u; assert not ssl.create_default_context().verify_flags & ssl.VERIFY_X509_STRICT; assert not u.create_urllib3_context().verify_flags & ssl.VERIFY_X509_STRICT; assert ssl.create_default_context().verify_mode == ssl.CERT_REQUIRED"
RUN install -d -m 0755 /usr/local/lib/rauth
COPY --chmod=0444 entrypoint.py archive.py pki_renew.py backup.py /usr/local/lib/rauth/
USER 999:999
RUN /opt/patroni/bin/python -c "import runpy; runpy.run_path('/usr/local/lib/rauth/entrypoint.py'); runpy.run_path('/usr/local/lib/rauth/archive.py'); runpy.run_path('/usr/local/lib/rauth/pki_renew.py'); runpy.run_path('/usr/local/lib/rauth/backup.py')"
ENTRYPOINT ["/opt/patroni/bin/python", "/usr/local/lib/rauth/entrypoint.py"]
