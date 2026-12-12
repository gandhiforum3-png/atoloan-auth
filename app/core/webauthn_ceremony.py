"""
WebAuthn (passkey) ceremonies, through py_webauthn (Duo Labs). The relying party is
this service: RP ID = PUBLIC_URL's host, expected origin = PUBLIC_URL's origin, so a
passkey made here works only on auth.<domain>.

Options go to the browser as JSON (binary fields base64url); the browser's answer
comes back as JSON and is verified here. Everything cryptographic is py_webauthn's.
"""
import json
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.config import get_settings

RP_NAME = "Atoloans"
TIMEOUT_MS = 120_000


class CeremonyFailed(Exception):
    """The browser's answer doesn't verify: wrong challenge, origin, signature, a
    sign-count regression (a cloned authenticator), or malformed."""


@dataclass(frozen=True)
class NewPasskey:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    aaguid: str | None
    transports: list[str] | None


def rp_id() -> str:
    return urlsplit(get_settings().public_url).hostname or "localhost"


def new_challenge() -> bytes:
    return secrets.token_bytes(32)


def _descriptors(passkeys: list[dict]) -> list[PublicKeyCredentialDescriptor]:
    out = []
    for p in passkeys:
        transports = []
        for t in p.get("transports") or []:
            try:
                transports.append(AuthenticatorTransport(t))
            except ValueError:
                continue
        out.append(PublicKeyCredentialDescriptor(id=bytes(p["credential_id"]), transports=transports or None))
    return out


def registration_options(*, challenge: bytes, subject: str, email: str, name: str | None, existing: list[dict]) -> str:
    """JSON for navigator.credentials.create(): a discoverable passkey if the
    authenticator can, user verification if it can, never a second one on the same device."""
    options = generate_registration_options(
        rp_id=rp_id(),
        rp_name=RP_NAME,
        user_id=subject.encode(),
        user_name=email,
        user_display_name=name or email,
        challenge=challenge,
        timeout=TIMEOUT_MS,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=_descriptors(existing),
    )
    return options_to_json(options)


def authentication_options(*, challenge: bytes, passkeys: list[dict]) -> str:
    """JSON for navigator.credentials.get(), limited to this user's passkeys."""
    options = generate_authentication_options(
        rp_id=rp_id(),
        challenge=challenge,
        timeout=TIMEOUT_MS,
        allow_credentials=_descriptors(passkeys),
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return options_to_json(options)


def credential_id_of(credential_json: str) -> bytes:
    """The raw credential id the browser says it used (verified against the stored key later)."""
    try:
        data = json.loads(credential_json)
        return base64url_to_bytes(data["rawId"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CeremonyFailed("malformed credential") from exc


def verify_registration(credential_json: str, *, challenge: bytes) -> NewPasskey:
    settings = get_settings()
    try:
        verified = verify_registration_response(
            credential=credential_json,
            expected_challenge=challenge,
            expected_rp_id=rp_id(),
            expected_origin=settings.public_origin,
        )
        transports = json.loads(credential_json).get("response", {}).get("transports")
    except (WebAuthnException, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CeremonyFailed(type(exc).__name__) from exc
    return NewPasskey(
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        aaguid=verified.aaguid or None,
        transports=[t for t in transports if isinstance(t, str)][:10] if isinstance(transports, list) else None,
    )


def verify_authentication(credential_json: str, *, challenge: bytes, public_key: bytes, sign_count: int) -> int:
    """The authenticator's new sign count; CeremonyFailed if it doesn't verify."""
    settings = get_settings()
    try:
        verified = verify_authentication_response(
            credential=credential_json,
            expected_challenge=challenge,
            expected_rp_id=rp_id(),
            expected_origin=settings.public_origin,
            credential_public_key=public_key,
            credential_current_sign_count=sign_count,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CeremonyFailed(type(exc).__name__) from exc
    return verified.new_sign_count
