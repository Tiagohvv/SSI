# client.py
import argparse
import socket
import threading
import os
import base64
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet
from client.logger import debug_print, set_logs, get_logs

from utils.packets import (
    EncryptedMessagePacket,
    GetCertificatePacket,
    PeerCertificatePacket,
    STSClientHelloPacket,
    STSServerResponsePacket,
    STSClientVerifyPacket,
    CertificateResponsePacket,
    UploadPrekeysPacket,
    FetchPrekeyBundlePacket,
    PrekeyBundlePacket,
    PrekeyRequestPacket,
    GroupInfoPacket,
    ContactsUpdatePacket,
    ContactsListPacket,
    deserialize_packet,
    serialize_packet,
    send_framed_data,
    recv_framed_data,
)
from utils.x3dh import X3DHManager
import client.storage as storage
from client.ui import ClientUIMixin
from client.messaging import ClientMessagingMixin


class Client(ClientUIMixin, ClientMessagingMixin):
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5000,
        key_path: str | None = None,
        cert_path: str | None = None,
        root_ca_path: str | None = "client/root_ca.crt",
        username: str | None = None,
        auto_request_cert: bool = False,
    ):
        self.host = host
        self.port = port
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.fernet = None
        self.username = username
        self.auto_request_cert = auto_request_cert

        # peer cert cache and sync events
        self.peer_certs: dict[str, bytes] = {}
        self.prekey_bundles: dict[str, dict] = {} # user -> bundle dict
        self.cert_events: dict[str, threading.Event] = {}
        self.bundle_events: dict[str, threading.Event] = {}

        self.x3dh = X3DHManager()
        self.spk_priv = None
        self.opks_priv: dict[bytes, any] = {} # public_bytes -> private_key

        self.client_priv_key = None
        self.client_cert_bytes = None
        self.root_ca = None
        self.server_cert = None
        self.contacts_path = None

        # Determine per-user storage paths
        user_dir = storage.get_user_dir(self.username)
        if key_path is None:
            key_path = storage.get_key_path(user_dir)
        if cert_path is None:
            cert_path = storage.get_cert_path(user_dir)
        if root_ca_path is None:
            root_ca_path = storage.get_root_ca_path()

        self.key_path = key_path
        self.cert_path = cert_path
        self.root_ca_path = root_ca_path

        # Contacts persistence
        self.contacts_path = storage.get_contacts_path(os.path.dirname(self.key_path)) if self.username else None
        self.contacts: dict[str, list[dict]] = storage.load_contacts(self.contacts_path)
        self.current_chat: str | None = None

        debug_print("[*] Loading client key and certificate...")

        # Load or generate private key
        self.client_priv_key = storage.load_private_key(self.key_path)
        if self.client_priv_key is None:
            # generate new EC private key for STS
            self.client_priv_key = ec.generate_private_key(ec.SECP256R1())
            storage.save_private_key(self.key_path, self.client_priv_key)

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
            storage.save_certificate(self.cert_path, cert_pem)
            self.client_cert_bytes = cert_pem

        # Load X3DH Prekeys
        self.load_prekeys()

        # Load CA Root
        self.root_ca = storage.load_root_ca(self.root_ca_path)

    def _validate_certificate(self, cert_bytes: bytes, issuer_cert: x509.Certificate, expected_common_name: str | None = None) -> x509.Certificate:
        cert = x509.load_pem_x509_certificate(cert_bytes)
        if cert.issuer != issuer_cert.subject:
            raise ValueError("Certificate was not issued by the expected issuer.")

        now = datetime.datetime.now(datetime.timezone.utc)
        if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
            raise ValueError("Certificate is outside its validity period.")

        issuer_pub = issuer_cert.public_key()
        if isinstance(issuer_pub, ec.EllipticCurvePublicKey):
            issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(issuer_pub, rsa.RSAPublicKey):
            issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes, PKCS1v15(), cert.signature_hash_algorithm)
        else:
            raise ValueError("Issuer has an unsupported public key type.")

        if expected_common_name is not None:
            common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if not common_names or common_names[0].value != expected_common_name:
                raise ValueError("Certificate common name does not match the expected identity.")

        return cert

    def _validate_server_certificate(self, cert_bytes: bytes) -> x509.Certificate:
        if self.root_ca is None:
            raise ValueError(f"Root CA certificate not loaded from '{self.root_ca_path}'.")
        return self._validate_certificate(cert_bytes, self.root_ca)

    def _validate_client_certificate(self, cert_bytes: bytes, expected_common_name: str | None = None) -> x509.Certificate:
        if self.server_cert is None:
            raise ValueError("Server certificate was not validated yet.")
        return self._validate_certificate(cert_bytes, self.server_cert, expected_common_name)

    def _certificate_matches_private_key(self, cert: x509.Certificate) -> bool:
        public_key_bytes = lambda key: key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return public_key_bytes(cert.public_key()) == public_key_bytes(self.client_priv_key.public_key())

    def save_contacts(self):
        storage.save_contacts(self.contacts_path, self.contacts)

    def sync_contact_to_server(self, contact_name: str):
        if not contact_name or contact_name == self.username:
            return
        try:
            self.send_packet(ContactsUpdatePacket(contact_name))
        except Exception as e:
            debug_print(f"[-] Failed to sync contact '{contact_name}' to server: {e}")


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
        debug_print("[*] Iniciando STS Handshake...")
        try:
            # Cliente gera a sua chave efémera DH
            client_dh_private = ec.generate_private_key(ec.SECP256R1())
            client_dh_pub_bytes = client_dh_private.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            # Enviar Msg 1: Diffie-Hellman do Cliente
            self.send_packet(STSClientHelloPacket(client_dh_pub_bytes))

            # Receber Msg 2: (DH_Servidor, Certificado, Assinatura)
            data = recv_framed_data(self.client_socket)
            if not data:
                return False
            response_packet = deserialize_packet(data)

            if not isinstance(response_packet, STSServerResponsePacket):
                print("[-] Handshake Failed: Expected STSServerResponsePacket.")
                return False

            server_dh_pub_bytes = response_packet.server_dh_pub_bytes

            server_cert = self._validate_server_certificate(response_packet.cert_bytes)
            self.server_cert = server_cert

            data_to_verify = server_dh_pub_bytes + client_dh_pub_bytes
            server_pub = server_cert.public_key()
            if isinstance(server_pub, ec.EllipticCurvePublicKey):
                server_pub.verify(
                    response_packet.signature,
                    data_to_verify,
                    ec.ECDSA(hashes.SHA256())
                )
            elif isinstance(server_pub, rsa.RSAPublicKey):
                server_pub.verify(
                    response_packet.signature,
                    data_to_verify,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ),
                    hashes.SHA256(),
                )
            else:
                raise ValueError("Server certificate uses an unsupported public key type.")
            debug_print("[+] Server Certificate and Signature Verified.")

            # Se a assinatura for válida, calcular a mesma chave
            server_dh_pub = serialization.load_pem_public_key(server_dh_pub_bytes)
            # Ensure the loaded public key is an EC key before using it in ECDH
            if not isinstance(server_dh_pub, ec.EllipticCurvePublicKey):
                debug_print("[-] Handshake Failed: Server DH key is not an elliptic-curve public key.")
                return False
            shared_secret = client_dh_private.exchange(ec.ECDH(), server_dh_pub)
            debug_print("[+] Shared Secret Computed.")
            derived_key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=b"sts_handshake"
            ).derive(shared_secret)

            # Ativar a encriptação
            self.fernet = Fernet(base64.urlsafe_b64encode(derived_key))

            # Assinar e Enviar Msg 3 (A framework send_packet vai encriptar isto automaticamente)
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

                debug_print("[+] STS Executado. Sessão Encriptada em Funcionalidade!")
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

                # show derived key in debug
                if self.fernet:
                    debug_print(f"\n[*] Derived session key (base64): {base64.urlsafe_b64encode(self.fernet._signing_key + self.fernet._encryption_key).decode()}")

                # Decrypt
                if self.fernet:
                    data = self.fernet.decrypt(data)

                packet = deserialize_packet(data, debug=get_logs())
                self.handle_packet(packet)

            except Exception as e:
                print(f"\n[-] Erro ao processar pacote: {e}")

    def send_packet(self, packet):
        serialized = serialize_packet(packet)
        if self.fernet:
            serialized = self.fernet.encrypt(serialized)
        send_framed_data(self.client_socket, serialized)



    def handle_packet(self, packet):
        if isinstance(packet, CertificateResponsePacket):
            debug_print(f"\n[+] Received Signed Certificate!")
            try:
                cert = self._validate_client_certificate(
                    packet.certificate_bytes,
                    expected_common_name=self.username if self.username else None,
                )
                if not self._certificate_matches_private_key(cert):
                    raise ValueError("Signed certificate does not match the local private key.")
                storage.save_certificate(self.cert_path, packet.certificate_bytes)
                self.client_cert_bytes = packet.certificate_bytes
                debug_print(f"[+] Saved to '{self.cert_path}'")
            except Exception as e:
                print(f"[-] Failed to save certificate: {e}")

        elif isinstance(packet, PeerCertificatePacket):
            if packet.certificate_bytes:
                try:
                    self._validate_client_certificate(
                        packet.certificate_bytes,
                        expected_common_name=packet.username,
                    )
                    self.peer_certs[packet.username] = packet.certificate_bytes
                    debug_print(f"[+] Cached validated certificate for {packet.username}")
                except Exception as e:
                    debug_print(f"[-] Rejected certificate for {packet.username}: {e}")
                finally:
                    if packet.username in self.cert_events:
                        self.cert_events[packet.username].set()
            else:
                # empty response = not found
                if packet.username in self.cert_events:
                    self.cert_events[packet.username].set()
                debug_print(f"[-] No certificate found for {packet.username}")

        elif isinstance(packet, PrekeyBundlePacket):
            if packet.ik_bytes:
                self.prekey_bundles[packet.username] = {
                    "ik": packet.ik_bytes,
                    "spk": packet.spk_bytes,
                    "sig": packet.spk_signature,
                    "opk": packet.opk_bytes
                }
                debug_print(f"[+] Received Prekey Bundle for {packet.username}")
            else:
                debug_print(f"[-] No Prekey Bundle found for {packet.username}")

            if packet.username in self.bundle_events:
                self.bundle_events[packet.username].set()

        elif isinstance(packet, PrekeyRequestPacket):
            debug_print(f"[*] Server requested {packet.count} more prekeys.")
            self.replenish_opks(packet.count)

        elif isinstance(packet, GroupInfoPacket):
            # Criar grupo nos contactos locais se não existir
            if packet.group_name not in self.contacts:
                self.contacts[packet.group_name] = {
                    "is_group": True,
                    "group_id": packet.group_id,
                    "members": packet.members,
                    "history": []
                }
                debug_print(f"[+] Novo grupo detetado: {packet.group_name}")

                # Injetar mensagem de boas-vindas
                self.contacts[packet.group_name]["history"].append({
                    "sender": "SISTEMA",
                    "content": f"Bem-vindo ao grupo '{packet.group_name}'!",
                    "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "read": False
                })
                self.save_contacts()
                if self.current_chat is None: self.display_menu()

        elif isinstance(packet, ContactsListPacket):
            for name in packet.contacts:
                if name not in self.contacts:
                    self.contacts[name] = {
                        "is_group": False,
                        "history": []
                    }
            self.save_contacts()

        elif isinstance(packet, EncryptedMessagePacket):
            self.handle_encrypted_message(packet)

    def get_peer_cert(self, username: str, timeout: int = 5) -> bytes | None:
        if username in self.peer_certs:
            return self.peer_certs[username]
        ev = threading.Event()
        self.cert_events[username] = ev
        self.send_packet(GetCertificatePacket(username))
        ev.wait(timeout)
        return self.peer_certs.get(username)

    def get_prekey_bundle(self, username: str, timeout: int = 5) -> dict | None:
        # Limpar cache para evitar reutilização de OPKs já consumidas
        self.prekey_bundles.pop(username, None)
        ev = threading.Event()
        self.bundle_events[username] = ev
        self.send_packet(FetchPrekeyBundlePacket(username))
        ev.wait(timeout)
        return self.prekey_bundles.get(username)

    def load_prekeys(self):
        user_dir = os.path.dirname(self.key_path)
        spk_path = storage.get_spk_path(user_dir)
        opks_path = storage.get_opks_path(user_dir)

        self.spk_priv = storage.load_spk(spk_path, self.x3dh)
        if self.spk_priv is not None:
            self.opks_priv = storage.load_opks(opks_path, self.x3dh)
            debug_print("[*] Loaded existing X3DH prekeys.")
        else:
            debug_print("[*] No file of prekeys found. Creating the files.")
            self.spk_priv = self.x3dh.generate_key_pair()
            storage.save_spk(spk_path, self.spk_priv, self.x3dh)
            self.save_opks()

    def save_opks(self):
        user_dir = os.path.dirname(self.key_path)
        opks_path = storage.get_opks_path(user_dir)
        storage.save_opks(opks_path, self.opks_priv, self.x3dh)

    def _send_prekeys_bundle(self, opks_list: list[bytes]):
        """Helper interno para assinar e enviar o bundle de prekeys para o servidor."""
        if not self.spk_priv:
            return

        spk_pub_bytes = self.x3dh.serialize_public_key(self.spk_priv.public_key())
        # Assinar a SPK com a Identity Key
        signature = self.client_priv_key.sign(spk_pub_bytes, ec.ECDSA(hashes.SHA256()))

        self.send_packet(UploadPrekeysPacket(spk_pub_bytes, signature, opks_list))

    def generate_opks(self, count: int) -> list[bytes]:
        """Gera 'count' novas OPKs, guarda-as localmente e retorna as chaves públicas."""
        new_pubs = []
        for _ in range(count):
            new_opk = self.x3dh.generate_key_pair()
            pub_bytes = new_opk.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            self.opks_priv[pub_bytes] = new_opk
            new_pubs.append(pub_bytes)

        self.save_opks()
        return new_pubs

    def upload_prekeys(self):
        """Upload inicial (apenas chaves mestras, sem OPKs)."""
        debug_print("[*] Uploading X3DH Identity and Signed Prekeys...")
        self._send_prekeys_bundle([])

    def replenish_opks(self, count: int):
        """Gera e faz upload de 'count' novas OPKs a pedido do servidor."""
        debug_print(f"[*] Generating {count} new OPKs for replenishment...")
        new_pubs = self.generate_opks(count)
        self._send_prekeys_bundle(new_pubs)



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Start chat client with per-client certificates")
    parser.add_argument("--name", default=None, help="Optional username used when generating self-signed cert or CSR subject")
    parser.add_argument("--auto-request-cert", action="store_true", help="Request CA-signed certificate from server after login via CSR")
    parser.add_argument("--logs", type=str, default="False", help="Enable debug logs (True/False)")
    args = parser.parse_args()

    # Update global logs flag
    if args.logs.lower() == "true":
        set_logs(True)
    else:
        set_logs(False)

    Client(
        username=args.name,
        auto_request_cert=args.auto_request_cert,
    ).start()
