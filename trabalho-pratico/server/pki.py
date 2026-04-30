import datetime
import ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec

# --- Configuration ---
CA_KEY_FILE = "server/root_ca.key"
CA_CERT_FILE = "server/root_ca.crt"
CLIENT_CA_CERT_FILE = "client/root_ca.crt"
SERVER_KEY_FILE = "server/server.key"
SERVER_CERT_FILE = "server/server.crt"
CLIENT_KEY_FILE = "client/client.key"
CLIENT_CERT_FILE = "client/client.crt"
SERVER_COMMON_NAME = "localhost"  # The hostname the client will connect to
SERVER_IP = "127.0.0.1"  # The IP the client acts on


def generate_private_key():
    """Generates an RSA private key (2048 bits)."""
    # return rsa.generate_private_key(
    #     public_exponent=65537,
    #     key_size=2048,
    # )
    return ec.generate_private_key(ec.SECP256R1())


def save_private_key(key, filename):
    """Saves a private key to a file (PEM format, no password)."""
    with open(filename, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    print(f"[+] Saved private key: {filename}")


def save_certificate(cert, filename):
    """Saves a certificate to a file (PEM format)."""
    with open(filename, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[+] Saved certificate: {filename}")


def main():
    import os

    os.makedirs("server", exist_ok=True)
    os.makedirs("client", exist_ok=True)

    print("--- 1. Generating Root CA ---")

    # 1. Generate CA Private Key
    ca_key = generate_private_key()
    save_private_key(ca_key, CA_KEY_FILE)

    # 2. Identify the CA
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "My Secure Chat App"),
            x509.NameAttribute(NameOID.COMMON_NAME, "My Chat Root CA"),
        ]
    )

    # 3. Create Self-Signed CA Certificate
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)  # Issuer is itself (Self-signed)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(
            # Valid for 10 years
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=3650)
        )
        .add_extension(
            # IMPORTANT: BasicConstraints(ca=True) marks this as a CA
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    save_certificate(ca_cert, CA_CERT_FILE)
    save_certificate(ca_cert, CLIENT_CA_CERT_FILE)

    print("\n--- 2. Generating Server Certificate ---")

    # 4. Generate Server Private Key
    server_key = generate_private_key()
    save_private_key(server_key, SERVER_KEY_FILE)

    server_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "My Secure Chat App"),
            x509.NameAttribute(NameOID.COMMON_NAME, SERVER_COMMON_NAME),
        ]
    )

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
        )
        .sign(ca_key, hashes.SHA256())
    )

    save_certificate(server_cert, SERVER_CERT_FILE)

    print("\n--- 3. Generating Client Test Certificate ---")
    client_key = generate_private_key()
    save_private_key(client_key, CLIENT_KEY_FILE)

    client_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "My Secure Chat App"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Client1"),
        ]
    )

    client_cert = (
        x509.CertificateBuilder()
        .subject_name(client_subject)
        .issuer_name(ca_subject)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
        )
        .sign(ca_key, hashes.SHA256())
    )

    save_certificate(client_cert, CLIENT_CERT_FILE)

    print("\n[SUCCESS] PKI setup complete.")


if __name__ == "__main__":
    main()
