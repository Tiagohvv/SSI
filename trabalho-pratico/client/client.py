# client.py
import argparse
import socket
import threading
import sys
import subprocess
import os
import time
import base64
import datetime
import json
import select
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from client.logger import debug_print, set_logs, get_logs

from utils.packets import (
    LoginPacket,
    EncryptedMessagePacket,
    GetCertificatePacket,
    PeerCertificatePacket,
    CertificateRequestPacket,
    STSClientHelloPacket,
    STSServerResponsePacket,
    STSClientVerifyPacket,
    CertificateResponsePacket,
    UploadPrekeysPacket,
    FetchPrekeyBundlePacket,
    PrekeyBundlePacket,
    PrekeyRequestPacket,
    CreateGroupPacket,
    GroupMessagePacket,
    GroupMessageHeader,
    GroupInfoPacket,
    deserialize_packet,
    serialize_packet,
    _encode_bytes,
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
        root_ca_path: str | None = None,
        username: str | None = None,
        auto_request_cert: bool = False,
        peer_certs: dict[str, bytes] | None = None,
        cert_events: dict[str, threading.Event] | None = None,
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

    def save_contacts(self):
        storage.save_contacts(self.contacts_path, self.contacts)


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

            # Validar Assinatura do Servidor e Gerar Chave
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
                debug_print("[+] Server Signature Verified.")
 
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
                # Não fechar - pode ser um pacote corrompido ou erro pontual

    def send_packet(self, packet):
        serialized = serialize_packet(packet)
        if self.fernet:
            serialized = self.fernet.encrypt(serialized)
        send_framed_data(self.client_socket, serialized)



    def handle_packet(self, packet):
        if isinstance(packet, CertificateResponsePacket):
            debug_print(f"\n[+] Received Signed Certificate!")
            try:
                storage.save_certificate(self.cert_path, packet.certificate_bytes)
                self.client_cert_bytes = packet.certificate_bytes
                debug_print(f"[+] Saved to '{self.cert_path}'")
            except Exception as e:
                print(f"[-] Failed to save certificate: {e}")

        elif isinstance(packet, PeerCertificatePacket):
            # Peer certificate response for a fetch request
            if packet.certificate_bytes:
                self.peer_certs[packet.username] = packet.certificate_bytes
                if packet.username in self.cert_events:
                    self.cert_events[packet.username].set()
                debug_print(f"[+] Cached certificate for {packet.username}")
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

        elif isinstance(packet, EncryptedMessagePacket):
            try:
                # Verify sender signature
                sender_cert = x509.load_pem_x509_certificate(packet.sender_cert_bytes)
                sender_pub = sender_cert.public_key()
                sender_name = sender_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

                # Data to verify depends on whether OPK was used
                data_to_verify = packet.ek_a_bytes + packet.ciphertext
                if packet.used_opk_bytes:
                    data_to_verify = packet.ek_a_bytes + packet.used_opk_bytes + packet.ciphertext

                if isinstance(sender_pub, ec.EllipticCurvePublicKey):
                    sender_pub.verify(packet.signature, data_to_verify, ec.ECDSA(hashes.SHA256()))
                else:
                    raise ValueError("Unsupported sender public key for signature verification")

                # Perform X3DH Recipient calculation
                ik_b_priv = self.client_priv_key
                # We need to find which SPK was used (we only have one)
                spk_b_priv = self.spk_priv 
                
                ik_a_pub = sender_pub
                ek_a_pub = self.x3dh.deserialize_public_key(packet.ek_a_bytes)
                
                opk_b_priv = None
                if packet.used_opk_bytes:
                    if packet.used_opk_bytes in self.opks_priv:
                        opk_b_priv = self.opks_priv.pop(packet.used_opk_bytes)
                        debug_print(f"[*] Found matching One-Time Prekey for message from {sender_name}")
                        # Save the updated opks.json
                        self.save_opks()
                    else:
                        debug_print(f"[!] Received message using unknown OPK from {sender_name}")

                shared_key = self.x3dh.calculate_x3dh_recipient(
                    ik_b_priv, spk_b_priv, ik_a_pub, ek_a_pub, opk_b_priv
                )

                if packet.group_id:
                    # É uma mensagem de grupo. shared_key é a chave de transporte
                    try:
                        f_transport = Fernet(base64.urlsafe_b64encode(shared_key))
                        msg_key = f_transport.decrypt(packet.group_key_encrypted)
                        
                        f_real = Fernet(msg_key)
                        message_text = f_real.decrypt(packet.ciphertext).decode("utf-8")
                        
                        # Encontrar nome do grupo pelo ID usando os novos metadados
                        group_target_name = None
                        for name, info in self.contacts.items():
                            if info.get("is_group") and info.get("group_id") == packet.group_id:
                                group_target_name = name
                                break
                        
                        if not group_target_name: group_target_name = f"GRUPO_{packet.group_id}"
                        
                        # Guardar no histórico do grupo
                        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        if group_target_name not in self.contacts:
                            # Caso de receber msg de grupo sem ter recebido InfoPacket antes
                            self.contacts[group_target_name] = {
                                "is_group": True,
                                "group_id": packet.group_id,
                                "members": [], # Desconhecidos por agora
                                "history": []
                            }
                        
                        self.contacts[group_target_name]["history"].append({
                            "sender": packet.sender_name or sender_name,
                            "content": message_text,
                            "timestamp": timestamp,
                            "read": (group_target_name == self.current_chat)
                        })
                        
                        if group_target_name == self.current_chat:
                            self.redraw_chat(group_target_name)
                        elif self.current_chat is None:
                            self.display_menu()
                    except Exception as e:
                        debug_print(f"[-] Erro ao decifrar mensagem de grupo: {e}")
                else:
                    # Mensagem privada normal
                    try:
                        f_transport = Fernet(base64.urlsafe_b64encode(shared_key))
                        msg_key = f_transport.decrypt(packet.group_key_encrypted)
                        
                        f_real = Fernet(msg_key)
                        plaintext = f_real.decrypt(packet.ciphertext).decode("utf-8")
                        
                        if sender_name not in self.contacts:
                            self.contacts[sender_name] = {
                                "is_group": False,
                                "history": []
                            }
                        
                        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        self.contacts[sender_name]["history"].append({
                            "sender": sender_name,
                            "content": plaintext,
                            "timestamp": timestamp,
                            "read": (sender_name == self.current_chat)
                        })
                        
                        if sender_name == self.current_chat:
                            self.redraw_chat(sender_name)
                        elif self.current_chat is None:
                            self.display_menu()
                    except Exception as e:
                        debug_print(f"[-] Erro ao decifrar mensagem privada: {e}")
                
                self.save_contacts()


            except Exception as e:
                debug_print(f"\n[-] Failed to process EncryptedMessage: {e}")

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
    parser.add_argument("--key", default=None, help="Path to client private key PEM (default: per-user path)")
    parser.add_argument("--cert", default=None, help="Path to client certificate PEM (default: per-user path)")
    parser.add_argument("--root", default=None, help="Path to root CA certificate PEM (default: client/root_ca.crt)")
    parser.add_argument("--host", default="127.0.0.1", help="Server host")
    parser.add_argument("--port", default=5000, type=int, help="Server port")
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
        host=args.host,
        port=args.port,
        key_path=args.key,
        cert_path=args.cert,
        root_ca_path=args.root,
        username=args.name,
        auto_request_cert=args.auto_request_cert,
    ).start()
