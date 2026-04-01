# server.py
import socket
import threading
import sys
import datetime
import base64
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet

from .client_instance import ClientInstance
from utils.packets import (
    LoginPacket,
    SendMessagePacket,
    STSClientHelloPacket,
    STSServerResponsePacket,
    STSClientVerifyPacket,
    CertificateRequestPacket,
    CertificateResponsePacket,
    deserialize_packet,
    recv_framed_data,
)
from .database import Database


class Server:
    def __init__(self, host="127.0.0.1", port=5000):
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        self.clients: list[ClientInstance] = []
        self.database = Database()
        self.load_certificates()

    def load_certificates(self):
        try:
            print("[*] Loading keys and certificates...")
            with open("server/server.key", "rb") as f:
                self.private_key = serialization.load_pem_private_key(
                    f.read(), password=None
                )
            with open("server/server.crt", "rb") as f:
                self.certificate_bytes = f.read()
            with open("server/root_ca.key", "rb") as f:
                self.ca_key = serialization.load_pem_private_key(
                    f.read(), password=None
                )
            with open("server/root_ca.crt", "rb") as f:
                self.ca_cert = x509.load_pem_x509_certificate(f.read())
            print("[+] Certificates loaded.")
        except FileNotFoundError:
            print("[-] Critical: Certificates not found! Run setup_pki.py first.")
            sys.exit(1)

    def start(self):
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        print(f"[*] Server listening on {self.host}:{self.port} (Encrypted)")

        try:
            while True:
                client_socket, client_address = self.server_socket.accept()
                print(f"[+] Connection from {client_address}")
                client_instance = ClientInstance(str(client_address), client_socket)
                self.clients.append(client_instance)

                t = threading.Thread(target=self.handle_client, args=(client_instance,))
                t.start()
        finally:
            self.server_socket.close()

    def handle_client(self, client_instance):
        try:
            if not self.perform_handshake(client_instance):
                return

            # --- Main Loop ---
            while True:
                data = recv_framed_data(client_instance.client_socket)
                if not data:
                    break

                # Decrypt
                if client_instance.fernet:
                    try:
                        data = client_instance.fernet.decrypt(data)
                    except Exception:
                        print("[-] Decryption failed.")
                        break

                self.handle_packet(client_instance, data)

        except Exception as e:
            print(f"[-] Error: {e}")
        finally:
            print(f"[-] Closed connection for {client_instance.client_id}")
            client_instance.client_socket.close()
            if client_instance in self.clients:
                self.clients.remove(client_instance)

    def perform_handshake(self, client_instance) -> bool:
        """STS Handshake to establish a Fernet session."""
        try:
            # 1. Receber Msg 1: Diffie-Hellman do Cliente
            data = recv_framed_data(client_instance.client_socket)
            if not data:
                return False
            hello_packet = deserialize_packet(data)

            if not isinstance(hello_packet, STSClientHelloPacket):
                print("[-] Handshake falhou: Esperado STSClientHelloPacket")
                return False

            client_dh_pub_bytes = hello_packet.client_dh_pub_bytes

            # 2. Servidor gera a sua chave efémera Diffie Hellman
            server_dh_private = ec.generate_private_key(ec.SECP256R1())
            server_dh_pub_bytes = server_dh_private.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # 3. Calcular a chave partilhada (HKDF)
            client_dh_pub = serialization.load_pem_public_key(client_dh_pub_bytes)
            shared_secret = server_dh_private.exchange(ec.ECDH(), client_dh_pub)

            derived_key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=b"sts_handshake"
            ).derive(shared_secret)

            # 4. Assinar (DH_Servidor + DH_Cliente) com a chave RSA do Servidor
            data_to_sign = server_dh_pub_bytes + client_dh_pub_bytes
            signature_server = self.private_key.sign(
                data_to_sign,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

            # 5. Enviar Msg 2: (DH_Servidor, Cert_Servidor, Assinatura) [Em modo CLEAR, sem Fernet ainda]
            client_instance.send_packet(
                STSServerResponsePacket(
                    server_dh_pub_bytes, self.certificate_bytes, signature_server
                )
            )

            # 6. Ligar encriptação na Camada de Transporte!
            client_instance.fernet = Fernet(base64.urlsafe_b64encode(derived_key))

            # 7. Receber Msg 3 do Cliente (AGORA JÁ ESTARÁ ENCRIPTADA)
            enc_data = recv_framed_data(client_instance.client_socket)
            if not enc_data:
                return False

            clear_data = client_instance.fernet.decrypt(enc_data)
            verify_packet = deserialize_packet(clear_data)

            if not isinstance(verify_packet, STSClientVerifyPacket):
                return False

            # 8. Validar Assinatura do Cliente (O cliente assinou DH_Cliente + DH_Servidor)
            client_cert = x509.load_pem_x509_certificate(verify_packet.cert_bytes)

            # (Opcional: Fazer verify chain of trust com self.ca_cert aqui)

            data_to_verify = (
                client_dh_pub_bytes + server_dh_pub_bytes
            )  # A ordem que o cliente usou

            client_cert.public_key().verify(
                verify_packet.signature,
                data_to_verify,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

            print(
                f"[+] STS Secure Session Established with {client_instance.client_id}!"
            )
            return True

        except Exception as e:
            print(f"[-] Handshake STS Failed: {e}")
            return False

    def handle_packet(self, client_instance, packet_bytes):
        packet = deserialize_packet(packet_bytes)

        if isinstance(packet, LoginPacket):
            print(f"[{client_instance.client_id}] Login: {packet.username}")
            client_instance.username = packet.username
            # TODO: Verify password with database

        elif isinstance(packet, SendMessagePacket):
            recipient = self.find_client(packet.recipient)
            if recipient:
                recipient.send_message(
                    client_instance.username or "Unknown", packet.message
                )

        elif isinstance(packet, CertificateRequestPacket):
            self.handle_csr(client_instance, packet)

    def handle_csr(self, client_instance, packet):
        print(f"[*] Processing CSR for {client_instance.username}...")
        try:
            csr = x509.load_pem_x509_csr(packet.csr_bytes)

            # Create Client Certificate signed by CA
            subject = x509.Name(
                [
                    x509.NameAttribute(
                        x509.NameOID.COMMON_NAME, client_instance.username or "Client"
                    ),
                ]
            )

            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self.ca_cert.subject)
                .public_key(csr.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.utcnow())
                .not_valid_after(
                    datetime.datetime.utcnow() + datetime.timedelta(days=365)
                )
                .sign(self.ca_key, hashes.SHA256())
            )

            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            client_instance.send_packet(CertificateResponsePacket(cert_pem))
            print(f"[+] Certificate issued to {client_instance.username}")

        except Exception as e:
            print(f"[-] CSR Processing failed: {e}")

    def find_client(self, username):
        for c in self.clients:
            if c.username == username:
                return c
        return None


if __name__ == "__main__":
    Server().start()
