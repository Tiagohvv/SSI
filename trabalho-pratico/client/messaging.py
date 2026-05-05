import base64
import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
from cryptography import x509
from cryptography.x509.oid import NameOID


from utils.packets import EncryptedMessagePacket, GroupMessageHeader, GroupMessagePacket
from client.logger import debug_print

class ClientMessagingMixin:
    def _prepare_x3dh_header(self, recipient: str, ciphertext: bytes) -> tuple[bytes, bytes, bytes, bytes | None]:
        """
        Executa o handshake X3DH sender e prepara o cabeçalho.
        Retorna (shared_key, ek_a_pub, signature, used_opk).
        """
        bundle = self.get_prekey_bundle(recipient)
        if not bundle:
            raise ValueError(f"Could not obtain prekey bundle for {recipient}")

        ik_b = self.x3dh.deserialize_public_key(bundle["ik"])
        spk_b = self.x3dh.deserialize_public_key(bundle["spk"])
        opk_b = self.x3dh.deserialize_public_key(bundle["opk"]) if bundle["opk"] else None
        
        # Verificar assinatura do bundle
        ik_b.verify(bundle["sig"], bundle["spk"], ec.ECDSA(hashes.SHA256()))
        
        # Gerar chave efémera EK_A
        ek_a_priv = self.x3dh.generate_key_pair()
        ek_a_pub_bytes = self.x3dh.serialize_public_key(ek_a_priv.public_key())
        
        # Calcular segredo partilhado
        shared_key = self.x3dh.calculate_x3dh_sender(
            self.client_priv_key, ek_a_priv, ik_b, spk_b, opk_b
        )
        
        # Assinar o cabeçalho/mensagem
        data_to_sign = ek_a_pub_bytes + ciphertext
        if bundle["opk"]:
            data_to_sign = ek_a_pub_bytes + bundle["opk"] + ciphertext
            
        signature = self.client_priv_key.sign(data_to_sign, ec.ECDSA(hashes.SHA256()))
        
        return shared_key, ek_a_pub_bytes, signature, bundle["opk"]

    def send_encrypted_message(self, recipient: str, message: str):
        try:
            # Gerar chave simétrica (AES-GCM) para esta mensagem
            msg_key = AESGCM.generate_key(bit_length=256)
            aesgcm = AESGCM(msg_key)
            nonce = os.urandom(12)
            raw_ciphertext = aesgcm.encrypt(nonce, message.encode(), None)
            message_ciphertext = nonce + raw_ciphertext
            
            # Preparar X3DH para transportar a msg_key
            shared_key, ek_a_pub, signature, opk = self._prepare_x3dh_header(recipient, message_ciphertext)
            
            # Derivar a chave de 32 bytes
            derived_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b"x3dh_message"
            ).derive(shared_key)

            # Preparar para o Fernet
            fernet_key = base64.urlsafe_b64encode(derived_key)

            # Inicializar a instância de transporte
            f_transport = Fernet(fernet_key)
            encrypted_msg_key = f_transport.encrypt(msg_key)
            
            pkt = EncryptedMessagePacket(
                recipient=recipient,
                ek_a_bytes=ek_a_pub,
                signature=signature,
                sender_cert_bytes=self.client_cert_bytes,
                ciphertext=message_ciphertext,
                used_opk_bytes=opk,
                group_key_encrypted=encrypted_msg_key # Reutilizamos este campo para transportar a chave
            )
            self.send_packet(pkt)
        except Exception as e:
            debug_print(f"[-] Failed to encrypt and send message via X3DH: {e}")

    def send_group_message(self, group_name: str, message: str):
        # Encontrar info do grupo
        info = self.contacts.get(group_name, {})
        group_id = info.get("group_id")
        members = info.get("members", [])
        
        if group_id is None:
            print("[-] Erro: ID do grupo não encontrado.")
            return

        # Gerar chave simétrica do grupo para esta mensagem (AES-GCM)
        msg_key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(msg_key)
        nonce = os.urandom(12)
        raw_ciphertext = aesgcm.encrypt(nonce, message.encode("utf-8"), None)
        ciphertext = nonce + raw_ciphertext
        
        # Preparar cabeçalhos para cada membro
        headers = {}
        for member in members:
            if member == self.username: continue
            try:
                shared_key, ek_a_pub, signature, opk = self._prepare_x3dh_header(member, ciphertext)
                
                # Derivar a chave de 32 bytes
                derived_key = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=None,
                    info=b"x3dh_message"
                ).derive(shared_key)

                # Preparar para o Fernet
                fernet_key = base64.urlsafe_b64encode(derived_key)

                # Inicializar a instância de transporte
                f_transport = Fernet(fernet_key)
                encrypted_msg_key = f_transport.encrypt(msg_key)
                
                # Usar GroupMessageHeader como fonte única de verdade da serialização
                header = GroupMessageHeader(
                    ek_a=ek_a_pub,
                    signature=signature,
                    sender_cert=self.client_cert_bytes,
                    encrypted_msg_key=encrypted_msg_key,
                    opk=opk
                )
                headers[member] = header.to_bytes()
            except Exception as e:
                debug_print(f"[-] Falha ao preparar chave para {member}: {e}")
        
        if headers:
            self.send_packet(GroupMessagePacket(group_id, headers, ciphertext))
            
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            info["history"].append({
                "sender": "EU",
                "content": message,
                "timestamp": timestamp,
                "read": True
            })
            self.save_contacts()

    def handle_encrypted_message(self, packet: EncryptedMessagePacket):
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
                    # Derivar a chave de 32 bytes (estilo STS)
                    derived_key = HKDF(
                        algorithm=hashes.SHA256(),
                        length=32,
                        salt=None,
                        info=b"x3dh_message"
                    ).derive(shared_key)

                    # Preparar para o Fernet
                    fernet_key = base64.urlsafe_b64encode(derived_key)

                    # Inicializar a instância de transporte
                    f_transport = Fernet(fernet_key)
                    msg_key = f_transport.decrypt(packet.group_key_encrypted)
                    
                    aesgcm = AESGCM(msg_key)
                    nonce = packet.ciphertext[:12]
                    raw_ciphertext = packet.ciphertext[12:]
                    message_text = aesgcm.decrypt(nonce, raw_ciphertext, None).decode("utf-8")
                    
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
                    # Derivar a chave de 32 bytes (estilo STS)
                    derived_key = HKDF(
                        algorithm=hashes.SHA256(),
                        length=32,
                        salt=None,
                        info=b"x3dh_message"
                    ).derive(shared_key)

                    # Preparar para o Fernet
                    fernet_key = base64.urlsafe_b64encode(derived_key)

                    # Inicializar a instância de transporte
                    f_transport = Fernet(fernet_key)
                    msg_key = f_transport.decrypt(packet.group_key_encrypted)
                    
                    aesgcm = AESGCM(msg_key)
                    nonce = packet.ciphertext[:12]
                    raw_ciphertext = packet.ciphertext[12:]
                    plaintext = aesgcm.decrypt(nonce, raw_ciphertext, None).decode("utf-8")
                    
                    if sender_name not in self.contacts:
                        self.contacts[sender_name] = {
                            "is_group": False,
                            "history": []
                        }
                        self.sync_contact_to_server(sender_name)
                    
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


