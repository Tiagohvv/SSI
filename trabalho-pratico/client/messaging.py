import base64
import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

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
            # Gerar chave Fernet efémera para esta mensagem
            msg_key = Fernet.generate_key()  # 44 bytes base64, pronto a usar diretamente
            f = Fernet(msg_key)
            message_ciphertext = f.encrypt(message.encode())
            
            # Preparar X3DH para transportar a msg_key
            shared_key, ek_a_pub, signature, opk = self._prepare_x3dh_header(recipient, message_ciphertext)
            
            # Cifrar a msg_key com a shared_key via Fernet
            f_transport = Fernet(base64.urlsafe_b64encode(shared_key))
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

        # Gerar chave simétrica do grupo para esta mensagem
        msg_key = Fernet.generate_key() 
        f = Fernet(msg_key)
        ciphertext = f.encrypt(message.encode("utf-8"))
        
        # Preparar cabeçalhos para cada membro
        headers = {}
        for member in members:
            if member == self.username: continue
            try:
                shared_key, ek_a_pub, signature, opk = self._prepare_x3dh_header(member, ciphertext)
                
                # Cifrar msg_key para o membro usando a shared_key do X3DH
                f_transport = Fernet(base64.urlsafe_b64encode(shared_key))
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
