"""Educational cryptographic primitives for P2P chat."""

import os
import base64
import json
from typing import Tuple, Dict, Optional
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


@dataclass
class IdentityKeys:
    """Long-term identity keys for a user."""
    x25519_private: X25519PrivateKey
    x25519_public: X25519PublicKey
    ed25519_private: Ed25519PrivateKey
    ed25519_public: Ed25519PublicKey
    
    @classmethod
    def generate(cls) -> "IdentityKeys":
        """Generate new identity key pair."""
        x25519_priv = X25519PrivateKey.generate()
        ed25519_priv = Ed25519PrivateKey.generate()
        return cls(
            x25519_private=x25519_priv,
            x25519_public=x25519_priv.public_key(),
            ed25519_private=ed25519_priv,
            ed25519_public=ed25519_priv.public_key(),
        )
    
    def to_bytes(self) -> Dict[str, bytes]:
        """Export keys as bytes."""
        return {
            "x25519_private": self.x25519_private.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            "x25519_public": self.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            "ed25519_private": self.ed25519_private.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            "ed25519_public": self.ed25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        }
    
    @classmethod
    def from_bytes(cls, data: Dict[str, bytes]) -> "IdentityKeys":
        """Import keys from bytes."""
        return cls(
            x25519_private=X25519PrivateKey.from_private_bytes(data["x25519_private"]),
            x25519_public=X25519PublicKey.from_public_bytes(data["x25519_public"]),
            ed25519_private=Ed25519PrivateKey.from_private_bytes(data["ed25519_private"]),
            ed25519_public=Ed25519PublicKey.from_public_bytes(data["ed25519_public"]),
        )


@dataclass
class SessionKeys:
    """Derived session keys for encryption."""
    send_key: bytes
    recv_key: bytes
    
    @classmethod
    def derive(cls, shared_secret: bytes, handshake_hash: bytes = None, is_initiator: bool = True) -> "SessionKeys":
        """Derive session keys from shared secret using HKDF.
        
        The initiator and responder derive opposite send/recv keys so that
        one party's send_key matches the other's recv_key.
        
        Uses handshake transcript hash as salt for key separation.
        """
        if handshake_hash is None:
            handshake_hash = os.urandom(32)
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=handshake_hash,
            info=b"p2p-chat-session",
        )
        key_material = hkdf.derive(shared_secret)
        
        if is_initiator:
            return cls(
                send_key=key_material[:32],
                recv_key=key_material[32:],
            )
        else:
            # Responder swaps send/recv keys
            return cls(
                send_key=key_material[32:],
                recv_key=key_material[:32],
            )


def x25519_shared_secret(priv: X25519PrivateKey, pub: X25519PublicKey) -> bytes:
    """Compute X25519 shared secret."""
    return priv.exchange(pub)


def sign_message(priv: Ed25519PrivateKey, message: bytes) -> bytes:
    """Sign a message with Ed25519."""
    return priv.sign(message)


def verify_signature(pub: Ed25519PublicKey, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature."""
    try:
        pub.verify(signature, message)
        return True
    except Exception:
        return False


def encrypt_message(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> Tuple[bytes, bytes, bytes]:
    """Encrypt message with AES-GCM.
    
    Returns (nonce, ciphertext, tag).
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    # AESGCM returns ciphertext + tag combined
    tag = ciphertext[-16:]
    actual_ciphertext = ciphertext[:-16]
    return nonce, actual_ciphertext, tag


def decrypt_message(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, associated_data: bytes = b"") -> bytes:
    """Decrypt message with AES-GCM."""
    aesgcm = AESGCM(key)
    combined = ciphertext + tag
    return aesgcm.decrypt(nonce, combined, associated_data)


def encrypt_message_chacha(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> Tuple[bytes, bytes]:
    """Encrypt message with ChaCha20-Poly1305.
    
    Returns (nonce, ciphertext_with_tag).
    """
    chacha = ChaCha20Poly1305(key)
    nonce = os.urandom(12)
    ciphertext = chacha.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def decrypt_message_chacha(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
    """Decrypt message with ChaCha20-Poly1305."""
    chacha = ChaCha20Poly1305(key)
    return chacha.decrypt(nonce, ciphertext, associated_data)