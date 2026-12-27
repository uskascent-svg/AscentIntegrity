import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.custody_export import create_signed_checkpoint, verify_signed_checkpoint


def test_signed_checkpoint_verifies_with_pinned_public_key():
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    envelope = create_signed_checkpoint(
        {"format": "test-v1", "head_hash": "a" * 64},
        base64.b64encode(private_bytes).decode("ascii"),
    )
    trusted_public = base64.b64encode(public_bytes).decode("ascii")
    assert verify_signed_checkpoint(envelope, trusted_public)


def test_signed_checkpoint_rejects_tampering_and_untrusted_key():
    first = Ed25519PrivateKey.generate()
    second = Ed25519PrivateKey.generate()
    first_private = first.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    first_public = first.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    second_public = second.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    envelope = create_signed_checkpoint(
        {"format": "test-v1", "head_hash": "b" * 64},
        base64.b64encode(first_private).decode("ascii"),
    )
    trusted = base64.b64encode(first_public).decode("ascii")
    envelope["manifest"]["head_hash"] = "c" * 64
    assert not verify_signed_checkpoint(envelope, trusted)
    assert not verify_signed_checkpoint(envelope, base64.b64encode(second_public).decode("ascii"))
