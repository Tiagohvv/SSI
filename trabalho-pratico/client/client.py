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
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout

# Global debug flag
logs = False

def debug_print(message: str):
    if logs:
        print(message)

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
    deserialize_packet,
    serialize_packet,
    send_framed_data,
    recv_framed_data,
)
from utils.x3dh import X3DHManager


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
        
        # Contacts persistence
        if self.username:
            user_dir = os.path.dirname(self.key_path)
            self.contacts_path = os.path.join(user_dir, "contacts.json")
        self.contacts: dict[str, list[dict]] = self.load_contacts()
        self.current_chat: str | None = None

        debug_print("[*] Loading client key and certificate...")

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
        
        # Load X3DH Prekeys
        self.load_prekeys()

        # Load CA Root (optional)
        try:
            with open(self.root_ca_path, "rb") as f:
                self.root_ca = x509.load_pem_x509_certificate(f.read())
        except FileNotFoundError:
            self.root_ca = None

    def load_contacts(self) -> dict[str, list[dict]]:
        if self.contacts_path and os.path.exists(self.contacts_path):
            try:
                with open(self.contacts_path, "r") as f:
                    return json.load(f)
            except Exception as e:
                print(f"[-] Erro ao carregar contactos: {e}")
        return {}

    def save_contacts(self):
        if self.contacts_path:
            try:
                os.makedirs(os.path.dirname(self.contacts_path), exist_ok=True)
                with open(self.contacts_path, "w") as f:
                    json.dump(self.contacts, f)
            except Exception as e:
                debug_print(f"[-] Erro ao guardar contactos: {e}")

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

            # 5. Ativar a encriptação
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

                packet = deserialize_packet(data, debug=logs)
                self.handle_packet(packet)

            except Exception as e:
                print(f"\n[-] Error: {e}")
                os._exit(0)

    def send_packet(self, packet):
        serialized = serialize_packet(packet)
        if self.fernet:
            serialized = self.fernet.encrypt(serialized)
        send_framed_data(self.client_socket, serialized)

    def handle_login(self):
        # Garantir que estamos com sessão ativa
        if not self.username:
            print("Por favor, faça login.")
            self.username = input("Username: ")
            user_dir = os.path.join("client", self.username)
            self.contacts_path = os.path.join(user_dir, "contacts.json")
            self.contacts = self.load_contacts()

        # Enviar pacote de login ao servidor
        packet = LoginPacket(self.username, "password")
        self.send_packet(packet)
        
        if self.auto_request_cert:
            try:
                builder = x509.CertificateSigningRequestBuilder().subject_name(
                    x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.username)])
                )
                csr = builder.sign(self.client_priv_key, hashes.SHA256())
                csr_pem = csr.public_bytes(serialization.Encoding.PEM)
                self.send_packet(CertificateRequestPacket(csr_pem))
                debug_print("[+] Sent CSR to server for CA signing")
            except Exception as e:
                print(f"[-] Failed to send CSR: {e}")
        
        # Upload X3DH Prekeys
        self.upload_prekeys()

    def get_sorted_contacts(self):
        # Retorna a lista de nomes de contactos ordenada pela última mensagem (mais recente primeiro)
        def get_last_timestamp(name):
            messages = self.contacts[name]
            if not messages:
                return "" # Sem mensagens -> fundo da lista
            return messages[-1]["timestamp"]
        
        return sorted(self.contacts.keys(), key=get_last_timestamp, reverse=True)

    def display_menu(self):
        if not logs:
            subprocess.run(["clear"], check=True)
        print("="*30)
        print(f" LOGADO COMO: {self.username}")
        print("="*30)
        print("0: Adicionar Contacto")
        
        sorted_names = self.get_sorted_contacts()
        for i, name in enumerate(sorted_names):
            messages = self.contacts[name]
            unread_count = sum(1 for m in messages if not m.get("read", True))
            unread_str = f" ({unread_count} novas)" if unread_count > 0 else ""
            print(f"{i+1}: {name}{unread_str}")
            
        print("exit: Sair do programa")
        print("-" * 30)

    def handle_add_contact(self):
        # Bloquear atualizações automáticas enquanto pedimos input
        old_chat_state = self.current_chat
        self.current_chat = "contactos"
        
        session = PromptSession()
        try:
            print("\n" + "-"*30)
            new_contact = session.prompt("Username do novo contacto: ").strip()
            print("-"*30)
            
            if not new_contact or new_contact == self.username:
                self.current_chat = old_chat_state
                return
            
            debug_print(f"[*] A verificar utilizador '{new_contact}' no servidor...")
            cert_bytes = self.get_peer_cert(new_contact)
            
            if cert_bytes:
                if new_contact not in self.contacts:
                    self.contacts[new_contact] = []
                    print(f"[+] Contacto '{new_contact}' adicionado.")
                else:
                    print(f"[*] O contacto '{new_contact}' já existe.")
            else:
                print(f"[-] Utilizador '{new_contact}' não encontrado.")
            
            # Pequena pausa para o utilizador ler o resultado
            time.sleep(1.5)
            
        except KeyboardInterrupt:
            pass
            
        self.current_chat = old_chat_state

    def redraw_chat(self, contact_name):
        # Limpar o terminal
        if not logs:
            subprocess.run(["clear"], check=True)
        print("="*40)
        print(f" CHAT COM: {contact_name} (Digite '/back' para sair)")
        print("="*40)
        
        history = self.contacts[contact_name]
        if not history:
            print(" (Nenhuma mensagem)")
        else:
            for msg in history:
                sender = "EU" if msg["sender"] == "me" else msg["sender"]
                print(f"[{msg['timestamp']}] {sender}: {msg['content']}")
        print("-" * 40)

    def open_chat(self, contact_name):
        self.current_chat = contact_name
        # Marcar todas como lidas ao entrar
        for msg in self.contacts[contact_name]:
            msg["read"] = True
            
        session = PromptSession()
        
        with patch_stdout():
            # Desenho inicial da página
            self.redraw_chat(contact_name)
            
            while True:
                try:
                    choice = session.prompt(f"[{contact_name}] >> ").strip()
                    
                    if choice.lower() == "/back":
                        break
                    elif choice:
                        # Enviar mensagem
                        self.send_encrypted_message(contact_name, choice)
                        # Adicionar ao histórico local
                        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        self.contacts[contact_name].append({
                            "sender": "me",
                            "content": choice,
                            "timestamp": timestamp,
                            "read": True
                        })
                        self.redraw_chat(contact_name)
                        
                except EOFError:
                    break
                except KeyboardInterrupt:
                    continue
        
        self.current_chat = None

    def input_loop(self):
        self.handle_login()
        session = PromptSession()

        with patch_stdout():
            while True:
                try:
                    self.display_menu()
                    choice = session.prompt("Escolha uma opção: ").strip()

                    match choice.lower():
                        case "exit":
                            print("[*] A guardar contactos e a sair...")
                            self.save_contacts()
                            os._exit(0)
                        case "0":
                            self.handle_add_contact()
                        case choice if choice.isdigit():
                            idx = int(choice) - 1
                            sorted_names = self.get_sorted_contacts()
                            if 0 <= idx < len(sorted_names):
                                self.open_chat(sorted_names[idx])
                            else:
                                print("[-] Opção inválida.")
                        case "":
                            continue
                        case _:
                            print("[-] Opção inválida. Use números ou 'exit'.")

                except KeyboardInterrupt:
                    self.save_contacts()
                    break
                except Exception as e:
                    debug_print(f"[-] Erro no loop de interface: {e}")

    def handle_packet(self, packet):
        if isinstance(packet, CertificateResponsePacket):
            debug_print(f"\n[+] Received Signed Certificate!")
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
                
                debug_print(f"[*] Derived X3DH key (base64): {base64.urlsafe_b64encode(shared_key).decode()}")
                f = Fernet(base64.urlsafe_b64encode(shared_key))
                plaintext = f.decrypt(packet.ciphertext).decode()

                debug_print(f"[*] Decrypted message from {sender_name}: {plaintext}")
                
                # Adicionar ao histórico
                sender_name = sender_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                
                if sender_name not in self.contacts:
                    self.contacts[sender_name] = []
                
                timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                is_read = (sender_name == self.current_chat)
                
                self.contacts[sender_name].append({
                    "sender": sender_name,
                    "content": plaintext,
                    "timestamp": timestamp,
                    "read": is_read
                })
                
                # Formatação
                if sender_name == self.current_chat:
                    # Reescrever a página se o chat estiver aberto
                    self.redraw_chat(self.current_chat)
                elif self.current_chat is None:
                    # Se estiver no menu, redesenha o menu com os novos contadores
                    self.display_menu()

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
        ev = threading.Event()
        self.bundle_events[username] = ev
        self.send_packet(FetchPrekeyBundlePacket(username))
        ev.wait(timeout)
        return self.prekey_bundles.get(username)

    def load_prekeys(self):
        user_dir = os.path.dirname(self.key_path)
        spk_path = os.path.join(user_dir, "spk.key")
        opks_path = os.path.join(user_dir, "opks.json")

        try:
            with open(spk_path, "rb") as f:
                self.spk_priv = self.x3dh.deserialize_private_key(f.read())
            
            if os.path.exists(opks_path):
                with open(opks_path, "r") as f:
                    opks_data = json.load(f)
                    for pub_b64, priv_pem in opks_data.items():
                        pub_bytes = base64.b64decode(pub_b64)
                        self.opks_priv[pub_bytes] = self.x3dh.deserialize_private_key(priv_pem.encode())
            debug_print("[*] Loaded existing X3DH prekeys.")
        except FileNotFoundError:
            debug_print("[*] No file of prekeys found. Creating the files.")
            self.spk_priv = self.x3dh.generate_key_pair()
            with open(spk_path, "wb") as f:
                f.write(self.x3dh.serialize_private_key(self.spk_priv))
            
            self.save_opks()

    def save_opks(self):
        user_dir = os.path.dirname(self.key_path)
        opks_path = os.path.join(user_dir, "opks.json")
        opks_data = {}
        for pub_bytes, priv_key in self.opks_priv.items():
            pub_b64 = base64.b64encode(pub_bytes).decode()
            priv_pem = self.x3dh.serialize_private_key(priv_key).decode()
            opks_data[pub_b64] = priv_pem
        with open(opks_path, "w") as f:
            json.dump(opks_data, f, indent=4)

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

    def send_encrypted_message(self, recipient: str, message: str):
        # Fetch recipient prekey bundle
        bundle = self.get_prekey_bundle(recipient)
        if not bundle:
            debug_print(f"[-] Could not obtain prekey bundle for {recipient}")
            return

        try:
            ik_b = self.x3dh.deserialize_public_key(bundle["ik"])
            spk_b = self.x3dh.deserialize_public_key(bundle["spk"])
            opk_b = self.x3dh.deserialize_public_key(bundle["opk"]) if bundle["opk"] else None
            
            # Verify bundle signature
            ik_b.verify(bundle["sig"], bundle["spk"], ec.ECDSA(hashes.SHA256()))
            
            # Sender generates ephemeral key EK_A
            ek_a_priv = self.x3dh.generate_key_pair()
            ek_a_pub_bytes = self.x3dh.serialize_public_key(ek_a_priv.public_key())
            
            # Perform X3DH
            shared_key = self.x3dh.calculate_x3dh_sender(
                self.client_priv_key, ek_a_priv, ik_b, spk_b, opk_b
            )
            
            debug_print(f"[*] Derived X3DH key (base64): {base64.urlsafe_b64encode(shared_key).decode()}")
            
            f = Fernet(base64.urlsafe_b64encode(shared_key))
            ciphertext = f.encrypt(message.encode())
            
            # Sign the message (EK_A + OPK_B_bytes + ciphertext)
            data_to_sign = ek_a_pub_bytes + ciphertext
            if bundle["opk"]:
                data_to_sign = ek_a_pub_bytes + bundle["opk"] + ciphertext
                
            sig = self.client_priv_key.sign(data_to_sign, ec.ECDSA(hashes.SHA256()))
            
            pkt = EncryptedMessagePacket(
                recipient, 
                ek_a_pub_bytes, 
                sig, 
                self.client_cert_bytes, 
                ciphertext, 
                bundle["opk"]
            )
            self.send_packet(pkt)

        except Exception as e:
            debug_print(f"[-] Failed to encrypt and send message via X3DH: {e}")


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
        logs = True
    else:
        logs = False

    Client(
        host=args.host,
        port=args.port,
        key_path=args.key,
        cert_path=args.cert,
        root_ca_path=args.root,
        username=args.name,
        auto_request_cert=args.auto_request_cert,
    ).start()
