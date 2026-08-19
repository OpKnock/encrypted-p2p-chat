"""CLI for Encrypted P2P Chat."""

import typer
import base64
from p2pchat.crypto import IdentityKeys
from p2pchat.protocol import ChatSession

cli = typer.Typer(name="p2pchat", help="Educational Encrypted P2P Chat")


@cli.command()
def generate_identity():
    """Generate a new identity key pair."""
    identity = IdentityKeys.generate()
    keys = identity.to_bytes()
    
    typer.echo("Identity generated successfully!")
    typer.echo(f"X25519 Public: {base64.b64encode(keys['x25519_public']).decode()}")
    typer.echo(f"Ed25519 Public: {base64.b64encode(keys['ed25519_public']).decode()}")
    typer.echo("\nSAVE YOUR PRIVATE KEYS SECURELY!")
    typer.echo(f"X25519 Private: {base64.b64encode(keys['x25519_private']).decode()}")
    typer.echo(f"Ed25519 Private: {base64.b64encode(keys['ed25519_private']).decode()}")


@cli.command()
def handshake(
    my_identity_file: str = typer.Option(..., help="Path to my identity JSON file"),
    peer_identity_pub: str = typer.Option(..., help="Peer's X25519 public key (base64)"),
):
    """Perform handshake with a peer."""
    import json
    
    with open(my_identity_file) as f:
        data = json.load(f)
    
    # Decode keys
    identity_data = {k: base64.b64decode(v) for k, v in data.items()}
    my_identity = IdentityKeys.from_bytes(identity_data)
    peer_pub = base64.b64decode(peer_identity_pub)
    
    session = ChatSession(my_identity, peer_pub)
    handshake_init = session.create_handshake_init()
    
    typer.echo("Handshake init created:")
    typer.echo(handshake_init.to_json())


@cli.command()
def demo():
    """Run a demo handshake between two parties."""
    from p2pchat.crypto import IdentityKeys
    from p2pchat.protocol import HandshakeInit
    
    # Generate two identities
    alice = IdentityKeys.generate()
    bob = IdentityKeys.generate()
    
    typer.echo("=== Alice and Bob Identity Keys ===")
    alice_keys = alice.to_bytes()
    bob_keys = bob.to_bytes()
    typer.echo(f"Alice X25519 Pub: {base64.b64encode(alice_keys['x25519_public']).decode()[:40]}...")
    typer.echo(f"Bob X25519 Pub: {base64.b64encode(bob_keys['x25519_public']).decode()[:40]}...")
    
    # Alice initiates handshake with Bob
    alice_session = ChatSession(alice, bob_keys["x25519_public"])
    handshake = alice_session.create_handshake_init()
    
    typer.echo("\n=== Handshake Initiated ===")
    typer.echo(f"Ephemeral Pub: {base64.b64encode(handshake.ephemeral_pub).decode()[:40]}...")
    typer.echo(f"Signature: {base64.b64encode(handshake.signature).decode()[:40]}...")
    
    # Bob processes handshake
    bob_session = ChatSession(bob, alice_keys["x25519_public"])
    resp = bob_session.process_handshake_init(handshake)
    
    typer.echo(f"\n=== Handshake Response ===")
    typer.echo(f"Bob's Ephemeral Pub: {base64.b64encode(resp.ephemeral_pub).decode()[:40]}...")
    
    # Alice processes response
    alice_session.process_handshake_resp(resp)
    
    if alice_session.established and bob_session.established:
        typer.echo("\n=== Session Established! ===")
        
        # Test message encryption
        msg = alice_session.encrypt_message("Hello Bob! This is encrypted.")
        typer.echo(f"\nAlice sends: {msg.message_id}")
        typer.echo(f"Ciphertext: {base64.b64encode(msg.ciphertext).decode()[:60]}...")
        
        # Bob decrypts
        decrypted = bob_session.decrypt_message(msg)
        typer.echo(f"Bob receives: {decrypted}")


def main():
    typer.run(demo)


if __name__ == "__main__":
    main()