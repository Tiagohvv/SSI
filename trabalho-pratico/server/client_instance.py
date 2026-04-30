from typing import Optional
from utils.packets import MessagePacket, serialize_packet, send_framed_data


class ClientInstance:
    def __init__(self, client_id, client_socket):
        self.client_id = client_id
        self.client_socket = client_socket
        self.username: Optional[str] = None
        self.fernet = None  # If set, encryption is enabled
        self.public_key = None
        self.cert_bytes: Optional[bytes] = None
        self.server_dh_private = None  # Guarda temporariamente a chave ECSDH Efémera

    def send_packet(self, packet):
        try:
            data = serialize_packet(packet)

            # --- Encryption Layer ---
            if self.fernet:
                data = self.fernet.encrypt(data)

            # --- Framing Layer ---
            send_framed_data(self.client_socket, data)

        except Exception as e:
            print(
                f"[-] Failed to send packet to {self.username or self.client_id}: {e}"
            )

    def send_message(self, sender: str, message: str):
        packet = MessagePacket(sender, message)
        self.send_packet(packet)
