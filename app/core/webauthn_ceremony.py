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
    """The domain passkeys belong to: WEBAUTHN_RP_ID (a parent domain shared with the
    sites' sign-in addresses), else PUBLIC_URL's host."""
    settings = get_settings()
    return settings.webauthn_rp_id or urlsplit(settings.public_url).hostname or "localhost"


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


def registration_options(*, challenge: bytes, subject: str, email: str, name: str | None, existing: list[dict],
                         strict: bool = False) -> str:
    """JSON for navigator.credentials.create(): never a second passkey on the same device.
    Dealers: a discoverable passkey and user verification if the authenticator can.
    Staff (`strict`): both required, since their passkey is the only factor and they
    sign in without typing who they are."""
    options = generate_registration_options(
        rp_id=rp_id(),
        rp_name=RP_NAME,
        user_id=subject.encode(),
        user_name=email,
        user_display_name=name or email,
        challenge=challenge,
        timeout=TIMEOUT_MS,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED if strict else ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED if strict else UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=_descriptors(existing),
    )
    return options_to_json(options)


def authentication_options(*, challenge: bytes, passkeys: list[dict], strict: bool = False) -> str:
    """JSON for navigator.credentials.get(), limited to this user's passkeys. With no
    passkeys listed (staff), the browser offers every passkey it has for this site."""
    options = generate_authentication_options(
        rp_id=rp_id(),
        challenge=challenge,
        timeout=TIMEOUT_MS,
        allow_credentials=_descriptors(passkeys),
        user_verification=UserVerificationRequirement.REQUIRED if strict else UserVerificationRequirement.PREFERRED,
    )
    return options_to_json(options)


def credential_id_of(credential_json: str) -> bytes:
    """The raw credential id the browser says it used (verified against the stored key later)."""
    try:
        data = json.loads(credential_json)
        return base64url_to_bytes(data["rawId"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CeremonyFailed("malformed credential") from exc


def user_handle_of(credential_json: str) -> bytes | None:
    """The user handle a discoverable passkey returns (the user.id given at registration)."""
    try:
        handle = json.loads(credential_json).get("response", {}).get("userHandle")
        return base64url_to_bytes(handle) if handle else None
    except (ValueError, TypeError, AttributeError) as exc:
        raise CeremonyFailed("malformed user handle") from exc


def verify_registration(credential_json: str, *, challenge: bytes, origin: str, strict: bool = False) -> NewPasskey:
    """`origin`: the page's own (sites.page_origin), which the browser signs.
    `strict`: the authenticator must have verified the user (PIN, fingerprint, face)."""
    try:
        verified = verify_registration_response(
            credential=credential_json,
            expected_challenge=challenge,
            expected_rp_id=rp_id(),
            expected_origin=origin,
            require_user_verification=strict,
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


def verify_authentication(credential_json: str, *, challenge: bytes, public_key: bytes, sign_count: int,
                          origin: str, strict: bool = False) -> int:
    """The authenticator's new sign count; CeremonyFailed if it doesn't verify.
    `origin`: the page's own (sites.page_origin). `strict`: the authenticator must have verified the user."""
    try:
        verified = verify_authentication_response(
            credential=credential_json,
            expected_challenge=challenge,
            expected_rp_id=rp_id(),
            expected_origin=origin,
            credential_public_key=public_key,
            credential_current_sign_count=sign_count,
            require_user_verification=strict,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise CeremonyFailed(type(exc).__name__) from exc
    return verified.new_sign_count
