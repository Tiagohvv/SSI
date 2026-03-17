from typing import Optional
from utils.packets import MessagePacket, serialize_packet


class ClientInstance:
    def __init__(self, client_id, client_socket):
        self.client_id = client_id
        self.client_socket = client_socket
        self.username: Optional[str] = None

    def send_packet(self, packet):
        try:

            self.client_socket.send(serialize_packet(packet))
        except Exception as e:
            print(f"[-] Failed to send packet to {self.username or self.client_id}: {e}")

    def send_message(self, sender: str, message: str):
        packet = MessagePacket(sender, message)
        self.send_packet(packet)
