# client.py
import socket
import threading
import sys
import os
import base64
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.fernet import Fernet

from utils.packets import (
    LoginPacket,
    MessagePacket,
    SendMessagePacket,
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
    def __init__(self, host="127.0.0.1", port=5000):
        self.host = host
        self.port = port
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.fernet = None

        print("[*] Carregando chaves e certificados de cliente...")
        try:
            with open("client/client.key", "rb") as f:
                self.client_priv_key = serialization.load_pem_private_key(
                    f.read(), password=None
                )
            with open("client/client.crt", "rb") as f:
                self.client_cert_bytes = f.read()
            # Load CA Root to verify server
            with open("client/root_ca.crt", "rb") as f:
                self.root_ca = x509.load_pem_x509_certificate(f.read())
        except FileNotFoundError:
            print("[-] Certificados em falta.")
            sys.exit(1)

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
            server_cert.public_key().verify(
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
            shared_secret = client_dh_private.exchange(ec.ECDH(), server_dh_pub)
            derived_key = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=b"sts_handshake"
            ).derive(shared_secret)

            # 5. Ativar a encriptação!
            self.fernet = Fernet(base64.urlsafe_b64encode(derived_key))

            # 6. Assinar e Enviar Msg 3 (A framework send_packet vai encriptar isto automaticamente)
            data_to_sign = client_dh_pub_bytes + server_dh_pub_bytes
            signature_client = self.client_priv_key.sign(
                data_to_sign,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

            self.send_packet(
                STSClientVerifyPacket(self.client_cert_bytes, signature_client)
            )

            print("[+] STS Executado. Sessão Encriptada em Funcionalidade!")
            return True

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
                    packet = LoginPacket(args[1], "password")
                    self.send_packet(packet)

                elif cmd == "send":
                    packet = SendMessagePacket(args[1], " ".join(args[2:]))
                    self.send_packet(packet)

            except KeyboardInterrupt:
                break

    def handle_packet(self, packet):
        if isinstance(packet, MessagePacket):
            print(f"\n[{packet.sender}]: {packet.message}")
        elif isinstance(packet, CertificateResponsePacket):
            print(f"\n[+] Received Signed Certificate!")
            with open("client.crt", "wb") as f:
                f.write(packet.certificate_bytes)
            print("[+] Saved to 'client.crt'")


if __name__ == "__main__":
    Client().start()
