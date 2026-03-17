import socket
import threading
import sys

from utils.packets import LoginPacket, MessagePacket, SendMessagePacket, deserialize_packet, serialize_packet

class Client:
    def __init__(self, host='127.0.0.1', port=5000):
        """
        Initializes the Client instance.
        """
        self.host = host
        self.port = port
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def start(self):
        """
        Connects to the server and starts the user interface loop.
        """
        try:
            self.client_socket.connect((self.host, self.port))
            print(f"[OPEN] Connected to server at {self.host}:{self.port}")

            receive_thread = threading.Thread(target=self.receive_messages)
            receive_thread.daemon = True
            receive_thread.start()

            self.input_loop()

        except ConnectionRefusedError:
            print("[-] Connection failed. Make sure the server is running.")
        finally:
            self.client_socket.close()

    def receive_messages(self):
        """
        Background task to continuously receive messages from the server.
        """
        while True:
            try:
                data = self.client_socket.recv(1024)
                if not data:
                    print("\n[-] Server closed the connection.")
                    sys.exit(0)

                self.handle_packet(data)

            except Exception as e:
                print(f"\n[-] Disconnected: {e}")
                sys.exit(0)

    def input_loop(self):
        """
        Main loop handling user input and dispatching commands.
        """
        print("Type your commands. Type 'quit' or 'exit' to disconnect.")

        while True:
            try:
                command = input(">> ")
                args = command.strip().split()

                if not command.strip():
                    continue

                if command.strip().lower() in ['exit', 'quit']:
                    print("Exiting...")
                    break

                if command.strip().lower() == 'login':
                  username = args[1] if len(args) > 1 else input("Username: ")
                  # password = args[2] if len(args) > 2 else input("Password: ")
                  packet = LoginPacket(username, "password")

                  self.client_socket.send(serialize_packet(packet))
                  continue

                if command.strip().lower() == 'send':
                  username = args[1] if len(args) > 1 else input("Recipient: ")
                  message = " ".join(args[2:]) if len(args) > 2 else input("Message: ")
                  packet = SendMessagePacket(username, message)

                  self.client_socket.send(serialize_packet(packet))
                  continue

            except KeyboardInterrupt:
                print("\nExiting...")
                break

    def handle_packet(self, data):
      # print(f"\n[Raw Data Received] {data}")
      packet = deserialize_packet(data)
      print(f"\n[Received Packet] Type: {type(packet).__name__}")
      if isinstance(packet, MessagePacket):
        print(f"[{packet.sender}]: {packet.message}")


if __name__ == "__main__":
    client = Client()
    client.start()
