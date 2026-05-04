from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os

class X3DHManager:
    def __init__(self):
        self.curve = ec.SECP256R1()

    def generate_key_pair(self):
        """Generates an EC private key pair."""
        private_key = ec.generate_private_key(self.curve)
        return private_key

    def serialize_public_key(self, public_key):
        """Serializes a public key to PEM format."""
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def deserialize_public_key(self, public_key_bytes):
        """Deserializes a public key from PEM format."""
        return serialization.load_pem_public_key(public_key_bytes)

    def serialize_private_key(self, private_key):
        """Serializes a private key to PEM format (no password)."""
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def deserialize_private_key(self, private_key_bytes):
        """Deserializes a private key from PEM format."""
        return serialization.load_pem_private_key(private_key_bytes, password=None)

    def compute_dh(self, private_key, public_key):
        """Computes a shared secret using ECDH."""
        return private_key.exchange(ec.ECDH(), public_key)

    def derive_key(self, shared_secret, info=b"x3dh_agreement"):
        """Derives a symmetric key from a shared secret using HKDF."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info,
        ).derive(shared_secret)

    def calculate_x3dh_sender(self, ik_a, ek_a, ik_b, spk_b, opk_b=None):
        """
        Performs the X3DH key agreement on the sender side.
        
        DH1 = DH(IK_A, SPK_B)
        DH2 = DH(EK_A, IK_B)
        DH3 = DH(EK_A, SPK_B)
        DH4 = DH(EK_A, OPK_B) (optional)
        
        SharedSecret = DH1 || DH2 || DH3 [|| DH4]
        """
        dh1 = self.compute_dh(ik_a, spk_b)
        dh2 = self.compute_dh(ek_a, ik_b)
        dh3 = self.compute_dh(ek_a, spk_b)
        
        secret = dh1 + dh2 + dh3
        
        if opk_b:
            dh4 = self.compute_dh(ek_a, opk_b)
            secret += dh4
            
        return self.derive_key(secret)

    def calculate_x3dh_recipient(self, ik_b, spk_b, ik_a, ek_a, opk_b=None):
        """
        Performs the X3DH key agreement on the recipient side.
        """
        dh1 = self.compute_dh(spk_b, ik_a)
        dh2 = self.compute_dh(ik_b, ek_a)
        dh3 = self.compute_dh(spk_b, ek_a)
        
        secret = dh1 + dh2 + dh3
        
        if opk_b:
            dh4 = self.compute_dh(opk_b, ek_a)
            secret += dh4
            
        return self.derive_key(secret)
