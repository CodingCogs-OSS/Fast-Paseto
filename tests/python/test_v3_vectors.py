#!/usr/bin/env python3
"""
PASETO v3 Test Vectors

v3 is the NIST-compliant version of PASETO that uses:
- v3.local: AES-256-CTR + HMAC-SHA-384 for authenticated encryption
- v3.public: P-384 ECDSA for digital signatures

Official vector checks (including byte-exact re-encryption) live in
tests/rust/v3_vectors.rs; these tests exercise the Python API.

Reference: https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version3.md
"""

import pytest

import fast_paseto


class TestV3LocalRoundTrip:
    """Test v3.local token round-trip encoding and decoding.

    v3.local uses AES-256-CTR + HMAC-SHA384 for authenticated encryption.
    """

    def test_basic_roundtrip(self):
        """Test basic v3.local encode/decode round-trip."""
        key = fast_paseto.generate_symmetric_key()
        payload = {
            "data": "this is a signed message",
            "exp": "2022-01-01T00:00:00+00:00",
        }

        token = fast_paseto.encode(key, payload, purpose="local", version="v3")
        assert token.startswith("v3.local.")

        decoded = fast_paseto.decode(token, key, purpose="local", version="v3")
        assert decoded.payload == payload
        assert decoded.version == "v3"
        assert decoded.purpose == "local"

    def test_roundtrip_with_footer(self):
        """Test v3.local round-trip with footer."""
        key = fast_paseto.generate_symmetric_key()
        payload = {"sub": "user123"}
        footer = {"kid": "UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo"}

        token = fast_paseto.encode(
            key, payload, purpose="local", version="v3", footer=footer
        )
        decoded = fast_paseto.decode(
            token, key, purpose="local", version="v3", footer=footer
        )

        assert decoded.payload == payload
        assert decoded.footer == footer

    def test_roundtrip_with_implicit_assertion(self):
        """Test v3.local round-trip with implicit assertion."""
        key = fast_paseto.generate_symmetric_key()
        payload = {"sub": "user123"}
        assertion = b'{"test-vector":"3-E-4"}'

        token = fast_paseto.encode(
            key, payload, purpose="local", version="v3", implicit_assertion=assertion
        )
        decoded = fast_paseto.decode(
            token, key, purpose="local", version="v3", implicit_assertion=assertion
        )

        assert decoded.payload == payload


class TestV3LocalSecurity:
    """Security tests for v3.local tokens."""

    def test_wrong_key_fails(self):
        """Test that decryption fails with wrong key."""
        correct_key = fast_paseto.generate_symmetric_key()
        wrong_key = fast_paseto.generate_symmetric_key()
        payload = {"data": "secret"}

        token = fast_paseto.encode(correct_key, payload, purpose="local", version="v3")

        with pytest.raises(fast_paseto.PasetoCryptoError):
            fast_paseto.decode(token, wrong_key, purpose="local", version="v3")

    def test_wrong_implicit_assertion_fails(self):
        """Test that decryption fails with wrong implicit assertion."""
        key = fast_paseto.generate_symmetric_key()
        payload = {"data": "secret"}
        correct_assertion = b"correct"
        wrong_assertion = b"wrong"

        token = fast_paseto.encode(
            key,
            payload,
            purpose="local",
            version="v3",
            implicit_assertion=correct_assertion,
        )

        with pytest.raises(fast_paseto.PasetoCryptoError):
            fast_paseto.decode(
                token,
                key,
                purpose="local",
                version="v3",
                implicit_assertion=wrong_assertion,
            )


class TestV3PublicRoundTrip:
    """Test v3.public token round-trip signing and verification.

    v3.public uses P-384 ECDSA for digital signatures.
    Note: v3 uses different key types than v2/v4 (P-384 instead of Ed25519).
    """

    def test_basic_roundtrip(self):
        """Test basic v3.public sign/verify round-trip."""
        secret_key, public_key = fast_paseto.generate_keypair("v3")
        assert len(secret_key) == 48
        assert len(public_key) == 49
        assert public_key[0] in (2, 3)

        payload = {"sub": "user123"}
        token = fast_paseto.encode(secret_key, payload, purpose="public", version="v3")
        assert token.startswith("v3.public.")

        decoded = fast_paseto.decode(token, public_key, purpose="public", version="v3")
        assert decoded.payload == payload
        assert decoded.version == "v3"
        assert decoded.purpose == "public"

    def test_roundtrip_with_footer(self):
        """Test v3.public round-trip with footer."""
        secret_key, public_key = fast_paseto.generate_keypair("v3")
        payload = {"sub": "user123"}
        footer = b"key-id-1"
        token = fast_paseto.encode(
            secret_key, payload, purpose="public", version="v3", footer=footer
        )
        decoded = fast_paseto.decode(
            token, public_key, purpose="public", version="v3", footer=footer
        )
        assert decoded.payload == payload

    def test_roundtrip_with_implicit_assertion(self):
        """Test v3.public round-trip with implicit assertion."""
        secret_key, public_key = fast_paseto.generate_keypair("v3")
        payload = {"sub": "user123"}
        assertion = b"bound-context"
        token = fast_paseto.encode(
            secret_key,
            payload,
            purpose="public",
            version="v3",
            implicit_assertion=assertion,
        )
        decoded = fast_paseto.decode(
            token,
            public_key,
            purpose="public",
            version="v3",
            implicit_assertion=assertion,
        )
        assert decoded.payload == payload

        with pytest.raises(fast_paseto.PasetoCryptoError):
            fast_paseto.decode(
                token,
                public_key,
                purpose="public",
                version="v3",
                implicit_assertion=b"other",
            )

    def test_wrong_public_key_fails(self):
        """A token signed by one key must not verify under another."""
        secret_key, _ = fast_paseto.generate_keypair("v3")
        _, other_public = fast_paseto.generate_keypair("v3")
        token = fast_paseto.encode(secret_key, {"a": 1}, purpose="public", version="v3")
        with pytest.raises(fast_paseto.PasetoCryptoError):
            fast_paseto.decode(token, other_public, purpose="public", version="v3")

    def test_paseto_instance_roundtrip(self):
        """The Paseto class supports v3 like the module functions."""
        paseto = fast_paseto.Paseto(default_exp=60, include_iat=True)
        secret_key, public_key = fast_paseto.generate_keypair("v3")
        token = paseto.encode(secret_key, {"sub": "a"}, purpose="public", version="v3")
        decoded = paseto.decode(token, public_key, purpose="public", version="v3")
        assert decoded.payload["sub"] == "a"
        assert "exp" in decoded.payload

        key = fast_paseto.generate_symmetric_key()
        token = paseto.encode(key, {"sub": "b"}, purpose="local", version="v3")
        assert (
            paseto.decode(token, key, purpose="local", version="v3").payload["sub"]
            == "b"
        )


class TestV3KeyLengths:
    """Test that v3 key length validation works correctly."""

    def test_v3_local_key_must_be_32_bytes(self):
        """Test that v3.local requires a 32-byte key."""
        payload = {"data": "test"}

        # Too short
        with pytest.raises(fast_paseto.PasetoKeyError):
            fast_paseto.encode(b"short", payload, purpose="local", version="v3")

        # Too long
        with pytest.raises(fast_paseto.PasetoKeyError):
            fast_paseto.encode(b"x" * 64, payload, purpose="local", version="v3")

    def test_v3_public_secret_key_must_be_48_bytes(self):
        """Test that v3.public signing requires a 48-byte secret key (P-384)."""
        payload = {"data": "test"}

        # Too short
        with pytest.raises(fast_paseto.PasetoKeyError):
            fast_paseto.encode(b"short", payload, purpose="public", version="v3")

        # Wrong length (64 bytes like Ed25519)
        with pytest.raises(fast_paseto.PasetoKeyError):
            fast_paseto.encode(b"x" * 64, payload, purpose="public", version="v3")

    def test_v3_public_verifying_key_length(self):
        """v3.public verification accepts 49- or 97-byte P-384 public keys only."""
        secret_key, _ = fast_paseto.generate_keypair("v3")
        token = fast_paseto.encode(secret_key, {"a": 1}, purpose="public", version="v3")
        with pytest.raises(fast_paseto.PasetoKeyError):
            fast_paseto.decode(token, b"x" * 32, purpose="public", version="v3")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
