import socket
import threading
import sys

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
                
                message = data.decode('utf-8')
                
                print(f"\n[Server] {message}")
                print(">> ")
                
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
                
                if not command.strip():
                    continue
                    
                if command.strip().lower() in ['exit', 'quit']:
                    print("Exiting...")
                    break
                    
                # Send raw command to the server
                self.client_socket.send(command.encode('utf-8'))
                
            except KeyboardInterrupt:
                print("\nExiting...")
                break

if __name__ == "__main__":
    client = Client()
    client.start()
