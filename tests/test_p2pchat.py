"""Tests for Encrypted P2P Chat."""

import os
import pytest
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from p2pchat.crypto import (
    IdentityKeys, SessionKeys, x25519_shared_secret,
    sign_message, verify_signature,
    encrypt_message, decrypt_message,
)
from p2pchat.protocol import (
    HandshakeInit, HandshakeResp, ChatMessage, ChatSession,
    MessageType,
)


class TestCrypto:
    def test_identity_keys_generation(self):
        identity = IdentityKeys.generate()
        assert identity.x25519_private is not None
        assert identity.x25519_public is not None
        assert identity.ed25519_private is not None
        assert identity.ed25519_public is not None
    
    def test_identity_keys_serialization(self):
        identity = IdentityKeys.generate()
        keys = identity.to_bytes()
        
        restored = IdentityKeys.from_bytes(keys)
        assert restored.x25519_public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ) == identity.x25519_public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    
    def test_x25519_shared_secret(self):
        alice = IdentityKeys.generate()
        bob = IdentityKeys.generate()
        
        secret_alice = x25519_shared_secret(alice.x25519_private, bob.x25519_public)
        secret_bob = x25519_shared_secret(bob.x25519_private, alice.x25519_public)
        
        assert secret_alice == secret_bob
        assert len(secret_alice) == 32
    
    def test_sign_verify(self):
        identity = IdentityKeys.generate()
        message = b"Hello, world!"
        
        signature = sign_message(identity.ed25519_private, message)
        assert verify_signature(identity.ed25519_public, message, signature)
        
        # Tampered message should fail
        assert not verify_signature(identity.ed25519_public, message + b"x", signature)
    
    def test_aesgcm_encrypt_decrypt(self):
        key = os.urandom(32)
        plaintext = b"Secret message"
        
        nonce, ciphertext, tag = encrypt_message(key, plaintext)
        decrypted = decrypt_message(key, nonce, ciphertext, tag)
        
        assert decrypted == plaintext
    
    def test_session_keys_derivation(self):
        secret = os.urandom(32)
        keys = SessionKeys.derive(secret)
        
        assert len(keys.send_key) == 32
        assert len(keys.recv_key) == 32
        assert keys.send_key != keys.recv_key


class TestProtocol:
    def test_handshake_init_serialization(self):
        identity = IdentityKeys.generate()
        ephemeral = X25519PrivateKey.generate()
        
        handshake = HandshakeInit(
            sender_identity_pub=identity.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            ephemeral_pub=ephemeral.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            signature=b"dummy_signature",
        )
        
        json_str = handshake.to_json()
        restored = HandshakeInit.from_json(json_str)
        
        assert restored.sender_identity_pub == handshake.sender_identity_pub
        assert restored.ephemeral_pub == handshake.ephemeral_pub
    
    def test_chat_message_serialization(self):
        msg = ChatMessage(
            sender_id="alice",
            recipient_id="bob",
            nonce=os.urandom(12),
            ciphertext=b"encrypted",
            tag=os.urandom(16),
            message_number=1,
        )
        
        json_str = msg.to_json()
        restored = ChatMessage.from_json(json_str)
        
        assert restored.sender_id == "alice"
        assert restored.recipient_id == "bob"
        assert restored.message_number == 1
    
    def test_full_handshake(self):
        alice = IdentityKeys.generate()
        bob = IdentityKeys.generate()
        
        # Alice creates handshake
        alice_session = ChatSession(
            alice, 
            bob.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            bob.ed25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )
        handshake = alice_session.create_handshake_init()
        
        # Bob processes
        bob_session = ChatSession(
            bob, 
            alice.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            alice.ed25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )
        resp = bob_session.process_handshake_init(handshake)
        
        # Alice processes response
        alice_session.process_handshake_resp(resp)
        
        # Both should have established sessions
        assert alice_session.established
        assert bob_session.established
        
        # Test message encryption/decryption
        msg = alice_session.encrypt_message("Hello Bob!")
        decrypted = bob_session.decrypt_message(msg)
        
        assert decrypted == "Hello Bob!"
    
    def test_key_rotation(self):
        alice = IdentityKeys.generate()
        bob = IdentityKeys.generate()
        
        alice_session = ChatSession(
            alice, 
            bob.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            bob.ed25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )
        bob_session = ChatSession(
            bob, 
            alice.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
            alice.ed25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )
        
        # Establish
        handshake = alice_session.create_handshake_init()
        resp = bob_session.process_handshake_init(handshake)
        alice_session.process_handshake_resp(resp)
        
        # Send multiple messages
        for i in range(5):
            msg = alice_session.encrypt_message(f"Message {i}")
            decrypted = bob_session.decrypt_message(msg)
            assert decrypted == f"Message {i}"