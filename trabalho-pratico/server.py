import socket
import threading

class Server:
    def __init__(self, host='127.0.0.1', port=5000):
        """
        Initializes the Server instance.
        """
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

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
                
                client_thread = threading.Thread(
                    target=self.handle_client, 
                    args=(client_socket, client_address)
                )
                client_thread.start()
                
        except KeyboardInterrupt:
            print("\n[-] Shutting down server gracefully...")
        finally:
            self.server_socket.close()

    def handle_client(self, client_socket, client_address):
        """
        Handles the lifecycle of a single client connection.
        """
        
        while True:
            try:
                data = client_socket.recv(1024)
                
                if not data:
                    # Client disconnected
                    break
                
                message = data.decode('utf-8').strip()
                print(f"[{client_address}] Received: {message}")
                
                response = f"Echo from server: {message}"
                client_socket.send(response.encode('utf-8'))
                
            except ConnectionResetError:
                break
                
            except Exception as e:
                print(f"[-] Error with client {client_address}: {e}")
                break
                
        # Clean up upon disconnection
        print(f"[-] Connection closed for {client_address}")
        client_socket.close()

if __name__ == "__main__":
    server = Server()
    server.start()
