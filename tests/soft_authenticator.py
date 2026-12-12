"""A software WebAuthn authenticator for tests: real P-256 keys, real CBOR and signatures,
"none" attestation, so py_webauthn verifies its answers exactly as a browser's."""
import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

_UP, _UV, _AT = 0x01, 0x04, 0x40


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class SoftAuthenticator:
    def __init__(self, rp_id: str, origin: str):
        self.rp_id, self.origin = rp_id, origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(16)
        self.count = 0
        self.user_handle: bytes | None = None  # user.id from registration: a discoverable passkey returns it

    def _cose_key(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})

    def _client_data(self, typ: str, challenge: str, origin: str | None = None) -> bytes:
        return json.dumps({"type": typ, "challenge": challenge, "origin": origin or self.origin, "crossOrigin": False}).encode()

    def _auth_data(self, flags: int, attested: bool = False) -> bytes:
        data = hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)
        if attested:
            data += b"\0" * 16 + struct.pack(">H", len(self.credential_id)) + self.credential_id + self._cose_key()
        return data

    def create(self, options_json: str, *, uv: bool = True) -> str:
        """The JSON a browser posts after navigator.credentials.create()."""
        options = json.loads(options_json)
        user_id = options["user"]["id"]
        self.user_handle = base64.urlsafe_b64decode(user_id + "=" * (-len(user_id) % 4))
        client_data = self._client_data("webauthn.create", options["challenge"])
        flags = _UP | _AT | (_UV if uv else 0)
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._auth_data(flags, attested=True)})
        return json.dumps({
            "id": b64u(self.credential_id), "rawId": b64u(self.credential_id), "type": "public-key",
            "response": {"clientDataJSON": b64u(client_data), "attestationObject": b64u(attestation), "transports": ["internal"]},
            "clientExtensionResults": {},
        })

    def get(self, options_json: str, *, count_step: int = 1, origin: str | None = None, uv: bool = True,
            user_handle: bytes | None = None) -> str:
        """The JSON a browser posts after navigator.credentials.get(). `user_handle`
        overrides the one remembered from create() (a discoverable passkey returns it)."""
        options = json.loads(options_json)
        self.count += count_step
        client_data = self._client_data("webauthn.get", options["challenge"], origin)
        auth_data = self._auth_data(_UP | (_UV if uv else 0))
        signature = self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return json.dumps({
            "id": b64u(self.credential_id), "rawId": b64u(self.credential_id), "type": "public-key",
            "response": {"clientDataJSON": b64u(client_data), "authenticatorData": b64u(auth_data), "signature": b64u(signature),
                         **({"userHandle": b64u(handle)} if (handle := user_handle or self.user_handle) else {})},
            "clientExtensionResults": {},
        })
