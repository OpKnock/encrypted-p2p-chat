"""P2P Chat protocol and message handling."""

import json
import time
import uuid
import base64
import os
import hashlib
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from p2pchat.crypto import (
    IdentityKeys, SessionKeys, x25519_shared_secret,
    sign_message, verify_signature,
    encrypt_message, decrypt_message,
    encrypt_message_chacha, decrypt_message_chacha,
)


class MessageType(Enum):
    """Types of chat messages."""
    HANDSHAKE_INIT = "handshake_init"
    HANDSHAKE_RESP = "handshake_resp"
    MESSAGE = "message"
    ACK = "ack"
    KEY_ROTATION = "key_rotation"
    DISCONNECT = "disconnect"


@dataclass
class HandshakeInit:
    """Initial handshake message."""
    message_type: str = MessageType.HANDSHAKE_INIT.value
    sender_identity_pub: bytes = b""
    ephemeral_pub: bytes = b""
    signature: bytes = b""
    timestamp: float = field(default_factory=time.time)
    
    def to_json(self) -> str:
        return json.dumps({
            "type": self.message_type,
            "sender_identity_pub": base64.b64encode(self.sender_identity_pub).decode(),
            "ephemeral_pub": base64.b64encode(self.ephemeral_pub).decode(),
            "signature": base64.b64encode(self.signature).decode(),
            "timestamp": self.timestamp,
        })
    
    @classmethod
    def from_json(cls, data: str) -> "HandshakeInit":
        d = json.loads(data)
        return cls(
            sender_identity_pub=base64.b64decode(d["sender_identity_pub"]),
            ephemeral_pub=base64.b64decode(d["ephemeral_pub"]),
            signature=base64.b64decode(d["signature"]),
            timestamp=d["timestamp"],
        )


@dataclass
class HandshakeResp:
    """Handshake response message."""
    message_type: str = MessageType.HANDSHAKE_RESP.value
    sender_identity_pub: bytes = b""
    ephemeral_pub: bytes = b""
    signature: bytes = b""
    timestamp: float = field(default_factory=time.time)
    
    def to_json(self) -> str:
        return json.dumps({
            "type": self.message_type,
            "sender_identity_pub": base64.b64encode(self.sender_identity_pub).decode(),
            "ephemeral_pub": base64.b64encode(self.ephemeral_pub).decode(),
            "signature": base64.b64encode(self.signature).decode(),
            "timestamp": self.timestamp,
        })
    
    @classmethod
    def from_json(cls, data: str) -> "HandshakeResp":
        d = json.loads(data)
        return cls(
            sender_identity_pub=base64.b64decode(d["sender_identity_pub"]),
            ephemeral_pub=base64.b64decode(d["ephemeral_pub"]),
            signature=base64.b64decode(d["signature"]),
            timestamp=d["timestamp"],
        )


@dataclass
class ChatMessage:
    """Encrypted chat message."""
    message_type: str = MessageType.MESSAGE.value
    message_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    sender_id: str = ""
    recipient_id: str = ""
    nonce: bytes = b""
    ciphertext: bytes = b""
    tag: bytes = b""
    timestamp: float = field(default_factory=time.time)
    message_number: int = 0
    
    def to_json(self) -> str:
        return json.dumps({
            "type": self.message_type,
            "message_id": self.message_id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "nonce": base64.b64encode(self.nonce).decode(),
            "ciphertext": base64.b64encode(self.ciphertext).decode(),
            "tag": base64.b64encode(self.tag).decode(),
            "timestamp": self.timestamp,
            "message_number": self.message_number,
        })
    
    @classmethod
    def from_json(cls, data: str) -> "ChatMessage":
        d = json.loads(data)
        return cls(
            message_id=d["message_id"],
            sender_id=d["sender_id"],
            recipient_id=d["recipient_id"],
            nonce=base64.b64decode(d["nonce"]),
            ciphertext=base64.b64decode(d["ciphertext"]),
            tag=base64.b64decode(d["tag"]),
            timestamp=d["timestamp"],
            message_number=d["message_number"],
        )


@dataclass
class Ack:
    """Message acknowledgment."""
    message_type: str = MessageType.ACK.value
    message_id: str = ""
    timestamp: float = field(default_factory=time.time)
    
    def to_json(self) -> str:
        return json.dumps({
            "type": self.message_type,
            "message_id": self.message_id,
            "timestamp": self.timestamp,
        })
    
    @classmethod
    def from_json(cls, data: str) -> "Ack":
        d = json.loads(data)
        return cls(
            message_id=d["message_id"],
            timestamp=d["timestamp"],
        )


class ChatSession:
    """Manages an encrypted chat session."""
    
    def __init__(self, my_identity: IdentityKeys, peer_x25519_pub: bytes, peer_ed25519_pub: bytes = None):
        self.my_identity = my_identity
        self.peer_x25519_pub = peer_x25519_pub
        self.peer_ed25519_pub = peer_ed25519_pub
        self.ephemeral_priv = None
        self.session_keys: Optional[SessionKeys] = None
        self.message_counter = 0
        self.peer_message_counter = 0
        self.established = False
    
    def create_handshake_init(self) -> HandshakeInit:
        """Create initial handshake message."""
        self.ephemeral_priv = X25519PrivateKey.generate()
        
        # Sign our ephemeral public key with our identity key
        ephemeral_pub_bytes = self.ephemeral_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        
        # Sign: ephemeral_pub + our_identity_pub
        identity_pub_bytes = self.my_identity.x25519_public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        to_sign = ephemeral_pub_bytes + identity_pub_bytes
        signature = sign_message(self.my_identity.ed25519_private, to_sign)
        
        return HandshakeInit(
            sender_identity_pub=identity_pub_bytes,
            ephemeral_pub=ephemeral_pub_bytes,
            signature=signature,
        )
    
    def process_handshake_init(self, handshake: HandshakeInit) -> HandshakeResp:
        """Process incoming handshake init and create response."""
        # Verify signature
        if not self.peer_ed25519_pub:
            raise ValueError("Peer Ed25519 public key not available for verification")
        
        peer_ed25519_pub = Ed25519PublicKey.from_public_bytes(self.peer_ed25519_pub)
        to_verify = handshake.ephemeral_pub + handshake.sender_identity_pub
        
        if not verify_signature(peer_ed25519_pub, to_verify, handshake.signature):
            raise ValueError("Invalid handshake signature")
        
        # Generate our ephemeral key
        self.ephemeral_priv = X25519PrivateKey.generate()
        
        # Compute shared secret
        peer_ephemeral = X25519PublicKey.from_public_bytes(handshake.ephemeral_pub)
        shared_secret = x25519_shared_secret(self.ephemeral_priv, peer_ephemeral)
        
        # Derive session keys (responder)
        handshake_hash = hashlib.sha256(
            handshake.ephemeral_pub + handshake.sender_identity_pub + 
            self.ephemeral_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ) + self.my_identity.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).digest()
        
        self.session_keys = SessionKeys.derive(shared_secret, handshake_hash, is_initiator=False)
        self.established = True
        
        # Create response
        identity_pub_bytes = self.my_identity.x25519_public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ephemeral_pub_bytes = self.ephemeral_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        
        to_sign = ephemeral_pub_bytes + identity_pub_bytes
        signature = sign_message(self.my_identity.ed25519_private, to_sign)
        
        return HandshakeResp(
            sender_identity_pub=identity_pub_bytes,
            ephemeral_pub=ephemeral_pub_bytes,
            signature=signature,
        )
    
    def process_handshake_resp(self, resp: HandshakeResp) -> bool:
        """Process handshake response and establish session."""
        # Verify signature
        if not self.peer_ed25519_pub:
            raise ValueError("Peer Ed25519 public key not available for verification")
        
        peer_ed25519_pub = Ed25519PublicKey.from_public_bytes(self.peer_ed25519_pub)
        to_verify = resp.ephemeral_pub + resp.sender_identity_pub
        
        if not verify_signature(peer_ed25519_pub, to_verify, resp.signature):
            raise ValueError("Invalid handshake response signature")
        
        # Compute shared secret
        peer_ephemeral = X25519PublicKey.from_public_bytes(resp.ephemeral_pub)
        shared_secret = x25519_shared_secret(self.ephemeral_priv, peer_ephemeral)
        
        # Derive session keys (initiator)
        handshake_hash = hashlib.sha256(
            self.ephemeral_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ) + self.my_identity.x25519_public.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ) + resp.ephemeral_pub + resp.sender_identity_pub
        ).digest()
        
        self.session_keys = SessionKeys.derive(shared_secret, handshake_hash, is_initiator=True)
        self.established = True
        return True
    
    def encrypt_message(self, plaintext: str) -> ChatMessage:
        """Encrypt a chat message."""
        if not self.established or not self.session_keys:
            raise ValueError("Session not established")
        
        self.message_counter += 1
        plaintext_bytes = plaintext.encode()
        nonce, ciphertext, tag = encrypt_message(self.session_keys.send_key, plaintext_bytes)
        
        return ChatMessage(
            sender_id="me",
            recipient_id="peer",
            nonce=nonce,
            ciphertext=ciphertext,
            tag=tag,
            message_number=self.message_counter,
        )
    
    def decrypt_message(self, msg: ChatMessage) -> str:
        """Decrypt a chat message."""
        if not self.established or not self.session_keys:
            raise ValueError("Session not established")
        
        plaintext = decrypt_message(
            self.session_keys.recv_key,
            msg.nonce,
            msg.ciphertext,
            msg.tag,
        )
        return plaintext.decode()