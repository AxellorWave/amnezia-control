"""Optional «Запомнить»: secrets in Windows Credential Manager through keyring.

Nothing is stored unless the administrator ticks the box. Failures of the
credential store never block a connection; the secret is simply not kept.
"""
from dataclasses import dataclass

SERVICE = "AmneziaControl"
KINDS = ("password", "passphrase", "sudo")


@dataclass
class Credentials:
    """Secrets for one connection. repr never shows them."""
    password: str = ""
    passphrase: str = ""
    sudo: str = ""

    def __repr__(self):
        filled = [kind for kind in KINDS if getattr(self, kind)]
        return f"Credentials(<{', '.join(filled) or 'empty'}>)"

    __str__ = __repr__


def _account(profile, kind):
    return f"{kind}:{profile.user}@{profile.host}:{profile.port}"


class SecretStore:
    def __init__(self, backend=None):
        self._backend = backend

    def _keyring(self):
        if self._backend is None:
            import keyring
            self._backend = keyring
        return self._backend

    def load(self, profile):
        credentials = Credentials()
        if not profile.remember:
            return credentials
        for kind in KINDS:
            try:
                value = self._keyring().get_password(SERVICE, _account(profile, kind))
            except Exception:
                value = None
            setattr(credentials, kind, value or "")
        return credentials

    def save(self, profile, credentials):
        """Keep or forget secrets according to profile.remember; False if the store failed."""
        if not profile.remember:
            self.forget(profile)
            return True
        ok = True
        for kind in KINDS:
            value = getattr(credentials, kind)
            try:
                if value:
                    self._keyring().set_password(SERVICE, _account(profile, kind), value)
                else:
                    self._delete(profile, kind)
            except Exception:
                ok = False
        return ok

    def forget(self, profile):
        for kind in KINDS:
            try:
                self._delete(profile, kind)
            except Exception:
                pass

    def _delete(self, profile, kind):
        keyring = self._keyring()
        try:
            keyring.delete_password(SERVICE, _account(profile, kind))
        except Exception as error:
            if type(error).__name__ != "PasswordDeleteError":
                raise
