# client.py
import argparse
import socket
import threading
import sys
import os
import time
import base64
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey

from utils.packets import (
    LoginPacket,
    MessagePacket,
    SendMessagePacket,
    EncryptedMessagePacket,
    GetCertificatePacket,
    PeerCertificatePacket,
    CertificateRequestPacket,
    STSClientHelloPacket,
    STSServerResponsePacket,
    STSClientVerifyPacket,
    CertificateResponsePacket,
    deserialize_packet,
    serialize_packet,
    send_framed_data,
    recv_framed_data,
)


class Client:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5000,
        key_path: str | None = None,
        cert_path: str | None = None,
        root_ca_path: str | None = None,
        username: str | None = None,
        auto_request_cert: bool = False,
    ):
        self.host = host
        self.port = port
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.fernet = None
        self.username = username
        self.auto_request_cert = auto_request_cert

        # Determine per-user storage paths when defaults are not explicitly provided.
        base_dir = "client"
        if key_path is None or cert_path is None:
            if self.username:
                user_dir = os.path.join(base_dir, self.username)
            else:
                user_dir = os.path.join(base_dir, f"instance_{os.getpid()}_{int(time.time())}")
            if key_path is None:
                key_path = os.path.join(user_dir, "client.key")
            if cert_path is None:
                cert_path = os.path.join(user_dir, "client.crt")
        if root_ca_path is None:
            root_ca_path = os.path.join(base_dir, "root_ca.crt")

        self.key_path = key_path
        self.cert_path = cert_path
        self.root_ca_path = root_ca_path

        print("[*] Loading client key and certificate...")

        # Load or generate private key
        try:
            with open(self.key_path, "rb") as f:
                self.client_priv_key = serialization.load_pem_private_key(
                    f.read(), password=None
                )
        except FileNotFoundError:
            # generate new EC private key for STS

            self.client_priv_key = ec.generate_private_key(ec.SECP256R1())
            key_dir = os.path.dirname(self.key_path)
            if key_dir:
                os.makedirs(key_dir, exist_ok=True)
            with open(self.key_path, "wb") as f:
                f.write(
                    self.client_priv_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                )
            try:
                os.chmod(self.key_path, 0o600)
            except Exception:
                pass

        # Load or create a self-signed certificate (used for initial STS)
        try:
            with open(self.cert_path, "rb") as f:
                self.client_cert_bytes = f.read()
        except FileNotFoundError:
            subject = x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, self.username or "Client")]
            )
            cert_builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(self.client_priv_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
                .not_valid_after(
                    datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
                )
            )
            cert_builder = cert_builder.add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            cert = cert_builder.sign(self.client_priv_key, hashes.SHA256())
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            cert_dir = os.path.dirname(self.cert_path)
            if cert_dir:
                os.makedirs(cert_dir, exist_ok=True)
            with open(self.cert_path, "wb") as f:
                f.write(cert_pem)
            try:
                os.chmod(self.cert_path, 0o644)
            except Exception:
                pass
            self.client_cert_bytes = cert_pem

        # Load CA Root (optional)
        try:
            with open(self.root_ca_path, "rb") as f:
                self.root_ca = x509.load_pem_x509_certificate(f.read())
        except FileNotFoundError:
            self.root_ca = None

        # peer cert cache and sync events
        self.peer_certs: dict[str, bytes] = {}
        self.cert_events: dict[str, threading.Event] = {}

    def start(self):
        try:
            self.client_socket.connect((self.host, self.port))

            if not self.perform_handshake():
                return
            receive_thread = threading.Thread(target=self.receive_messages)
            receive_thread.daemon = True
            receive_thread.start()

            self.input_loop()

        except Exception as e:
            print(f"[-] Connection failed: {e}")
        finally:
            self.client_socket.close()

    def perform_handshake(self):
        print("[*] Iniciando STS Handshake...")
        try:
            # 1. Cliente gera a sua chave efémera DH
            client_dh_private = ec.generate_private_key(ec.SECP256R1())
            client_dh_pub_bytes = client_dh_private.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # 2. Enviar Msg 1: Diffie-Hellman do Cliente
            self.send_packet(STSClientHelloPacket(client_dh_pub_bytes))

            # 3. Receber Msg 2: (DH_Servidor, Certificado, Assinatura)
            data = recv_framed_data(self.client_socket)
            if not data:
                return False
            response_packet = deserialize_packet(data)

            if not isinstance(response_packet, STSServerResponsePacket):
                print("[-] Handshake Failed: Expected STSServerResponsePacket.")
                return False

            server_dh_pub_bytes = response_packet.server_dh_pub_bytes

            # 4. Validar Assinatura do Servidor e Gerar Chave
            server_cert = x509.load_pem_x509_certificate(response_packet.cert_bytes)

            data_to_verify = server_dh_pub_bytes + client_dh_pub_bytes
            server_pub = server_cert.public_key()

            if isinstance(server_pub, rsa.RSAPublicKey):
                server_pub.verify(
                    response_packet.signature,
                    data_to_verify,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ),
                    hashes.SHA256(),
                )
                print("[+] Server Signature Verified.")

            # Se a assinatura for válida, calcular a mesma chave!
            server_dh_pub = serialization.load_pem_public_key(server_dh_pub_bytes)
            # Ensure the loaded public key is an EC key before using it in ECDH
            if not isinstance(server_dh_pub, ec.EllipticCurvePublicKey):
                print("[-] Handshake Failed: Server DH key is not an elliptic-curve public key.")
                return False
            shared_secret = client_dh_private.exchange(ec.ECDH(), server_dh_pub)
            print("[+] Shared Secret Computed.")
            derived_key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=b"sts_handshake"
            ).derive(shared_secret)

            # 5. Ativar a encriptação!
            self.fernet = Fernet(base64.urlsafe_b64encode(derived_key))

            # 6. Assinar e Enviar Msg 3 (A framework send_packet vai encriptar isto automaticamente)
            data_to_sign = client_dh_pub_bytes + server_dh_pub_bytes
            priv = self.client_priv_key

            if isinstance(priv, ec.EllipticCurvePrivateKey):
                signature_client = priv.sign(
                    data_to_sign,
                    ec.ECDSA(hashes.SHA256())
                )

                self.send_packet(
                    STSClientVerifyPacket(self.client_cert_bytes, signature_client)
                )

                print("[+] STS Executado. Sessão Encriptada em Funcionalidade!")
                return True

            return False
        except Exception as e:
            print(f"[-] Erro no Handshake: {e}")
            return False

    def receive_messages(self):
        while True:
            try:
                data = recv_framed_data(self.client_socket)
                if not data:
                    print("\n[-] Server closed the connection.")
                    os._exit(0)

                # show derived key in debug (do not log raw keys in production!)
                if self.fernet:
                    print(f"\n[*] Derived session key (base64): {base64.urlsafe_b64encode(self.fernet._signing_key + self.fernet._encryption_key).decode()}")

                # Decrypt
                if self.fernet:
                    data = self.fernet.decrypt(data)

                packet = deserialize_packet(data)
                self.handle_packet(packet)

            except Exception as e:
                print(f"\n[-] Error: {e}")
                os._exit(0)

    def send_packet(self, packet):
        serialized = serialize_packet(packet)
        if self.fernet:
            serialized = self.fernet.encrypt(serialized)
        send_framed_data(self.client_socket, serialized)

    def input_loop(self):
        print("Commands: login <user>, send <user> <msg>, exit")
        while True:
            try:
                command = input(">> ")
                args = command.strip().split()
                if not args:
                    continue

                cmd = args[0].lower()

                if cmd in ["exit", "quit"]:
                    break

                elif cmd == "login":
                    username = args[1]
                    packet = LoginPacket(username, "password")
                    self.send_packet(packet)

                    # Optionally request CA-signed certificate after login
                    if self.auto_request_cert:
                        try:
                            builder = x509.CertificateSigningRequestBuilder().subject_name(
                                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username)])
                            )
                            csr = builder.sign(self.client_priv_key, hashes.SHA256())
                            csr_pem = csr.public_bytes(serialization.Encoding.PEM)
                            self.send_packet(CertificateRequestPacket(csr_pem))
                            print("[+] Sent CSR to server for CA signing")
                        except Exception as e:
                            print(f"[-] Failed to send CSR: {e}")

                elif cmd == "send":
                    recipient = args[1]
                    message = " ".join(args[2:])
                    self.send_encrypted_message(recipient, message)

            except KeyboardInterrupt:
                break

    def handle_packet(self, packet):
        if isinstance(packet, MessagePacket):
            print(f"\n[{packet.sender}]: {packet.message}")
        elif isinstance(packet, CertificateResponsePacket):
            print(f"\n[+] Received Signed Certificate!")
            try:
                cert_dir = os.path.dirname(self.cert_path)
                if cert_dir:
                    os.makedirs(cert_dir, exist_ok=True)
                with open(self.cert_path, "wb") as f:
                    f.write(packet.certificate_bytes)
                try:
                    os.chmod(self.cert_path, 0o644)
                except Exception:
                    pass
                self.client_cert_bytes = packet.certificate_bytes
                print(f"[+] Saved to '{self.cert_path}'")
            except Exception as e:
                print(f"[-] Failed to save certificate: {e}")

        elif isinstance(packet, PeerCertificatePacket):
            # Peer certificate response for a fetch request
            if packet.certificate_bytes:
                self.peer_certs[packet.username] = packet.certificate_bytes
                if packet.username in self.cert_events:
                    self.cert_events[packet.username].set()
                print(f"[+] Cached certificate for {packet.username}")
            else:
                # empty response = not found
                if packet.username in self.cert_events:
                    self.cert_events[packet.username].set()
                print(f"[-] No certificate found for {packet.username}")

        elif isinstance(packet, EncryptedMessagePacket):
            try:
                # Verify sender signature and decrypt
                sender_cert = x509.load_pem_x509_certificate(packet.sender_cert_bytes)
                sender_pub = sender_cert.public_key()

                data_to_verify = packet.transport_info + packet.ciphertext

                if isinstance(sender_pub, ec.EllipticCurvePublicKey):
                    sender_pub.verify(packet.signature, data_to_verify, ec.ECDSA(hashes.SHA256()))
                else:
                    raise ValueError("Unsupported sender public key for signature verification")

                # Decrypt based on transport type
                # Ephemeral EC ECDH
                eph_pub = serialization.load_pem_public_key(packet.transport_info)
                if not isinstance(self.client_priv_key, ec.EllipticCurvePrivateKey) or not isinstance(eph_pub, ec.EllipticCurvePublicKey):
                    raise ValueError("Client private key or Server public key not EC, cannot perform ECDH")
                shared = self.client_priv_key.exchange(ec.ECDH(), eph_pub)
                derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"e2ee").derive(shared)
                print(f"[*] Derived E2EE key for message for {packet.recipient} (base64): {base64.urlsafe_b64encode(derived).decode()}")
                f = Fernet(base64.urlsafe_b64encode(derived))
                plaintext = f.decrypt(packet.ciphertext).decode()

                print(f"\n[{sender_cert.subject.rfc4514_string()}]: {plaintext}")
            except Exception as e:
                print(f"\n[-] Failed to process EncryptedMessage: {e}")

    def get_peer_cert(self, username: str, timeout: int = 5) -> bytes | None:
        if username in self.peer_certs:
            return self.peer_certs[username]
        ev = threading.Event()
        self.cert_events[username] = ev
        self.send_packet(GetCertificatePacket(username))
        ev.wait(timeout)
        return self.peer_certs.get(username)

    def send_encrypted_message(self, recipient: str, message: str):
        # Fetch recipient cert
        cert_bytes = self.get_peer_cert(recipient)
        if not cert_bytes:
            print(f"[-] Could not obtain certificate for {recipient}")
            return

        try:
            recipient_cert = x509.load_pem_x509_certificate(cert_bytes)
            recipient_pub = recipient_cert.public_key()
            plaintext = message.encode()

            # If recipient public key is EC -> ephemeral ECDH
            if isinstance(recipient_pub, ec.EllipticCurvePublicKey):
                print("[*] Recipient has EC key, using ephemeral ECDH encryption")
                eph_priv = ec.generate_private_key(ec.SECP256R1())
                eph_pub_bytes = eph_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                shared = eph_priv.exchange(ec.ECDH(), recipient_pub)
                derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"e2ee").derive(shared)
                f = Fernet(base64.urlsafe_b64encode(derived))
                ciphertext = f.encrypt(plaintext)
                data_to_sign = eph_pub_bytes + ciphertext

                # Sign
                if isinstance(self.client_priv_key, ec.EllipticCurvePrivateKey):
                    sig = self.client_priv_key.sign(data_to_sign, ec.ECDSA(hashes.SHA256()))
                else:
                    raise ValueError("Unsupported client private key for signing")

                pkt = EncryptedMessagePacket(recipient, eph_pub_bytes, sig, self.client_cert_bytes, ciphertext)
                self.send_packet(pkt)

            else:
                print("[-] Recipient public key type unsupported for E2EE")

        except Exception as e:
            print(f"[-] Failed to encrypt and send message: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Start chat client with per-client certificates")
    parser.add_argument("--key", default=None, help="Path to client private key PEM (default: per-user path)")
    parser.add_argument("--cert", default=None, help="Path to client certificate PEM (default: per-user path)")
    parser.add_argument("--root", default=None, help="Path to root CA certificate PEM (default: client/root_ca.crt)")
    parser.add_argument("--host", default="127.0.0.1", help="Server host")
    parser.add_argument("--port", default=5000, type=int, help="Server port")
    parser.add_argument("--name", default=None, help="Optional username used when generating self-signed cert or CSR subject")
    parser.add_argument("--auto-request-cert", action="store_true", help="Request CA-signed certificate from server after login via CSR")
    args = parser.parse_args()

    Client(
        host=args.host,
        port=args.port,
        key_path=args.key,
        cert_path=args.cert,
        root_ca_path=args.root,
        username=args.name,
        auto_request_cert=args.auto_request_cert,
    ).start()
