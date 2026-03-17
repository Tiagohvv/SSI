import socket
import threading

from client_instance import ClientInstance
from utils.packets import LoginPacket, SendMessagePacket, deserialize_packet

class Server:
    def __init__(self, host='127.0.0.1', port=5000):
        """
        Initializes the Server instance.
        """
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.clients: list[ClientInstance] = []

    def start(self):
        """
        Starts the server and listens for incoming connections.
        """
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        print(f"[*] Server listening on {self.host}:{self.port}")

        try:
            while True:
                client_socket, client_address = self.server_socket.accept()
                print(f"[+] New connection established from {client_address}")

                client_instance = ClientInstance(client_id=str(client_address), client_socket=client_socket)
                self.clients.append(client_instance)

                client_thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_instance, client_address)
                )
                client_thread.start()

        except KeyboardInterrupt:
            print("\n[-] Shutting down server gracefully...")
        finally:
            self.server_socket.close()

    def handle_client(self, client_instance, client_address):
        """
        Handles the lifecycle of a single client connection.
        """

        while True:
            try:
                data = client_instance.client_socket.recv(1024)

                if not data:
                    break

                self.handle_packet(client_instance, data)

            except ConnectionResetError:
                break

            except Exception as e:
                print(f"[-] Error with client {client_address}: {e}")
                break

        print(f"[-] Connection closed for {client_address}")
        client_instance.client_socket.close()

    def handle_packet(self, client_instance: ClientInstance, packet_data: bytes):
        """
        Handles incoming packets from clients.
        """

        packet = deserialize_packet(packet_data)

        if isinstance(packet, LoginPacket):
            print(f"[{client_instance.client_id}] Login attempt: {packet.username}")
            client_instance.username = packet.username

        if isinstance(packet, SendMessagePacket):
          recipient_client = self.__find_client_by_username(packet.recipient)
          if recipient_client:
            print(f"[{client_instance.username}] Sending message to {packet.recipient}: {packet.message}")
            username = client_instance.username or "Unknown"
            recipient_client.send_message(username, packet.message)
          else:
            print(f"[-] User '{packet.recipient}' not found for message from {client_instance.username}")


    def __find_client_by_username(self, username: str) -> ClientInstance | None:
        """
        Helper function to find a client instance by username.
        """
        for client in server.clients:
            if client.username == username:
                return client
        return None


if __name__ == "__main__":
    server = Server()
    server.start()
