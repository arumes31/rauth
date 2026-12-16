"""Keep the pre-3.13 X.509 checks for the cluster's own PKI.

Python 3.13 (ssl.create_default_context) and urllib3 on 3.13 switch on VERIFY_X509_STRICT, which
rejects leaves without an Authority Key Identifier; the cluster's leaves have none. Chain, expiry
and hostname/pin verification are unchanged.
shortcut: masks VERIFY_X509_STRICT process-wide; remove once the PKI reissues leaves with key IDs.
"""
import ssl

_flags = ssl.SSLContext.verify_flags
ssl.SSLContext.verify_flags = property(
    _flags.fget, lambda self, value: _flags.fset(self, value & ~ssl.VERIFY_X509_STRICT)
)
