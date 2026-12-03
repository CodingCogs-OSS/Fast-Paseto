"""Spec compliance, interoperability and fast-paseto 0.1.0 compatibility.

- Official paseto-standard vectors decode through the Python API.
- Tokens interoperate with pyseto, an independent spec-compliant library.
- v4.local tokens and PASERK strings produced by the published 0.1.0 wheel
  (tests/vectors/fast-paseto-0.1.0-compat.json) keep working; decoding the
  tokens emits a DeprecationWarning.
"""

import json
import warnings
from pathlib import Path

import pytest
import pyseto
from pyseto import Key

import fast_paseto

VECTORS = Path(__file__).resolve().parents[1] / "vectors"


def _load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _success_vectors(version: str, purpose: str) -> list[dict]:
    prefix = f"{version}.{purpose}."
    return [
        v
        for v in _load(f"{version}.json")["tests"]
        if v["token"].startswith(prefix) and not v["expect-fail"]
    ]


COMPAT = _load("fast-paseto-0.1.0-compat.json")
COMPAT_KEY = bytes.fromhex(COMPAT["key"])
COMPAT_FOOTER = COMPAT["footer"].encode()
COMPAT_IA = COMPAT["implicit-assertion"].encode()
COMPAT_PAYLOAD = json.loads(COMPAT["payload"])


def _compat_args(name: str) -> dict:
    return {
        "footer": COMPAT_FOOTER if "footer" in name else None,
        "implicit_assertion": COMPAT_IA if "implicit" in name else None,
    }


# --------------------------------------------------------------------------
# Official vectors through the Python API
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector", _success_vectors("v4", "local"), ids=lambda v: v["name"]
)
def test_official_v4_local_vectors(vector):
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        token = fast_paseto.decode(
            vector["token"],
            bytes.fromhex(vector["key"]),
            footer=vector["footer"].encode() or None,
            implicit_assertion=vector["implicit-assertion"].encode() or None,
        )
    assert token.payload == json.loads(vector["payload"])


@pytest.mark.parametrize(
    "vector", _success_vectors("v3", "local"), ids=lambda v: v["name"]
)
def test_official_v3_local_vectors(vector):
    token = fast_paseto.decode(
        vector["token"],
        bytes.fromhex(vector["key"]),
        version="v3",
        footer=vector["footer"].encode() or None,
        implicit_assertion=vector["implicit-assertion"].encode() or None,
    )
    assert token.payload == json.loads(vector["payload"])


@pytest.mark.parametrize(
    "vector", _success_vectors("v3", "public"), ids=lambda v: v["name"]
)
def test_official_v3_public_vectors(vector):
    token = fast_paseto.decode(
        vector["token"],
        bytes.fromhex(vector["public-key"]),
        purpose="public",
        version="v3",
        footer=vector["footer"].encode() or None,
        implicit_assertion=vector["implicit-assertion"].encode() or None,
    )
    assert token.payload == json.loads(vector["payload"])


# --------------------------------------------------------------------------
# Interoperability with pyseto
# --------------------------------------------------------------------------


@pytest.mark.parametrize("version", [3, 4])
def test_local_tokens_interoperate_with_pyseto(version):
    key = fast_paseto.generate_symmetric_key()
    pkey = Key.new(version, "local", key)
    payload = {"sub": "user-1", "role": "admin"}
    footer = b'{"kid":"k1"}'
    ia = b"context"

    ours = fast_paseto.encode(
        key, payload, version=f"v{version}", footer=footer, implicit_assertion=ia
    )
    decoded = pyseto.decode(pkey, ours, deserializer=json, implicit_assertion=ia)
    assert decoded.payload == payload
    assert decoded.footer == json.loads(footer)

    theirs = pyseto.encode(
        pkey, json.dumps(payload).encode(), footer=footer, implicit_assertion=ia
    ).decode()
    assert (
        fast_paseto.decode(
            theirs, key, version=f"v{version}", footer=footer, implicit_assertion=ia
        ).payload
        == payload
    )


def test_v3_public_tokens_interoperate_with_pyseto():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private = ec.generate_private_key(ec.SECP384R1())
    secret = private.private_numbers().private_value.to_bytes(48, "big")
    public = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    payload = {"sub": "user-1"}
    ia = b"context"

    ours = fast_paseto.encode(
        secret, payload, purpose="public", version="v3", implicit_assertion=ia
    )
    decoded = pyseto.decode(
        Key.new(3, "public", public_pem), ours, deserializer=json, implicit_assertion=ia
    )
    assert decoded.payload == payload

    theirs = pyseto.encode(
        Key.new(3, "public", private_pem),
        json.dumps(payload).encode(),
        implicit_assertion=ia,
    ).decode()
    assert (
        fast_paseto.decode(
            theirs, public, purpose="public", version="v3", implicit_assertion=ia
        ).payload
        == payload
    )


def test_new_v4_local_tokens_do_not_warn():
    key = fast_paseto.generate_symmetric_key()
    token = fast_paseto.encode(key, {"a": 1})
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        assert fast_paseto.decode(token, key).payload == {"a": 1}
        assert fast_paseto.Paseto().decode(token, key).payload == {"a": 1}


# --------------------------------------------------------------------------
# fast-paseto 0.1.0 compatibility (deprecated, removal planned for 1.1.0)
# --------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(COMPAT["v4-local"]))
def test_0_1_0_tokens_still_decode_with_deprecation_warning(name):
    token = COMPAT["v4-local"][name]
    with pytest.warns(DeprecationWarning, match="fast-paseto 0.1.0"):
        decoded = fast_paseto.decode(token, COMPAT_KEY, **_compat_args(name))
    assert decoded.payload == COMPAT_PAYLOAD


@pytest.mark.parametrize("name", sorted(COMPAT["v4-local"]))
def test_0_1_0_tokens_decode_through_paseto_class(name):
    token = COMPAT["v4-local"][name]
    with pytest.warns(DeprecationWarning, match="removed in fast-paseto 1.1.0"):
        decoded = fast_paseto.Paseto().decode(token, COMPAT_KEY, **_compat_args(name))
    assert decoded.payload == COMPAT_PAYLOAD


def test_0_1_0_tokens_still_authenticate():
    """The fallback keeps every check: wrong key, footer or assertion fail."""
    token = COMPAT["v4-local"]["footer-and-implicit-assertion"]
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        with pytest.raises(fast_paseto.PasetoCryptoError):
            fast_paseto.decode(
                token,
                fast_paseto.generate_symmetric_key(),
                footer=COMPAT_FOOTER,
                implicit_assertion=COMPAT_IA,
            )
        with pytest.raises(fast_paseto.PasetoCryptoError):
            fast_paseto.decode(
                token, COMPAT_KEY, footer=COMPAT_FOOTER, implicit_assertion=b"other"
            )
        with pytest.raises(fast_paseto.PasetoValidationError):
            fast_paseto.decode(
                token, COMPAT_KEY, footer=b"other", implicit_assertion=COMPAT_IA
            )


def test_0_1_0_fallback_can_be_made_an_error():
    token = COMPAT["v4-local"]["plain"]
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        with pytest.raises(DeprecationWarning):
            fast_paseto.decode(token, COMPAT_KEY)


def test_0_1_0_paserk_output_is_unchanged():
    paserk = COMPAT["paserk"]
    secret = bytes.fromhex(COMPAT["secret-key"])
    public = bytes.fromhex(COMPAT["public-key"])
    wrapping_key = bytes.fromhex(COMPAT["wrapping-key"])
    password = COMPAT["password"]

    assert fast_paseto.local_unwrap(paserk["local-wrap"], wrapping_key) == COMPAT_KEY
    assert fast_paseto.secret_unwrap(paserk["secret-wrap"], wrapping_key) == secret
    assert fast_paseto.local_pw_decrypt(paserk["local-pw"], password) == COMPAT_KEY
    assert fast_paseto.secret_pw_decrypt(paserk["secret-pw"], password) == secret
    assert fast_paseto.generate_lid(COMPAT_KEY) == paserk["lid"]
    assert fast_paseto.generate_sid(secret) == paserk["sid"]
    assert fast_paseto.generate_pid(public) == paserk["pid"]
    assert fast_paseto.to_paserk_local(COMPAT_KEY) == paserk["local"]
    assert fast_paseto.to_paserk_secret(secret) == paserk["secret"]
    assert fast_paseto.to_paserk_public(public) == paserk["public"]
