import os
import time
import datetime
import subprocess
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from utils.packets import LoginPacket, CertificateRequestPacket, CreateGroupPacket
from client.logger import debug_print, get_logs
import client.storage as storage

class ClientUIMixin:
    def handle_login(self):
        session = PromptSession()
        # Garantir que estamos com sessão ativa
        if not self.username:
            print("Por favor, faça login.")
            self.username = session.prompt("Username: ").strip()
            self.password = session.prompt("Password: ", is_password=True).strip()
            user_dir = storage.get_user_dir(self.username)
            self.contacts_path = storage.get_contacts_path(user_dir)
            self.contacts = storage.load_contacts(self.contacts_path)
        elif not self.password:
            self.password = session.prompt("Password: ", is_password=True).strip()

        # Enviar pacote de login ao servidor
        packet = LoginPacket(self.username, self.password or "")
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
            contact_info = self.contacts.get(name, {})
            history = contact_info.get("history", [])
            if not history:
                return "" # Sem mensagens -> fundo da lista
            return history[-1]["timestamp"]
        
        return sorted(self.contacts.keys(), key=get_last_timestamp, reverse=True)

    def get_only_contacts(self):
        """Retorna apenas os nomes de utilizadores que não são grupos."""
        contacts_list = []
        for name, info in self.contacts.items():
            if not info.get("is_group", False):
                contacts_list.append(name)
        return sorted(contacts_list)

    def display_menu(self):
        if not get_logs():
            subprocess.run(["clear"], check=True)
            
        print("\n" + "=" * 30)
        print(f" LOGADO COMO: {self.username}")
        print("=" * 30)
        print("0: Adicionar Contacto")
        print("g: Criar Grupo")
        
        # Listar contactos e grupos ordenados por atividade
        sorted_names = self.get_sorted_contacts()
        self.menu_mapping = {}
        for i, name in enumerate(sorted_names):
            info = self.contacts.get(name, {})
            is_group = info.get("is_group", False)
            history = info.get("history", [])
            unread = sum(1 for m in history if not m.get("read", True))
            
            unread_str = f" ({unread} novas)" if unread > 0 else ""
            label = f"[GRUPO] {name}" if is_group else name
            print(f"{i+1}: {label}{unread_str}")
            self.menu_mapping[str(i+1)] = name
            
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
                    self.contacts[new_contact] = {
                        "is_group": False,
                        "history": []
                    }
                    self.save_contacts()
                    self.sync_contact_to_server(new_contact)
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
        if not get_logs():
            subprocess.run(["clear"], check=True)
        print("="*40)
        print(f" CHAT COM: {contact_name} (Digite '/back' para sair)")
        print("="*40)
        
        info = self.contacts.get(contact_name, {})
        history = info.get("history", [])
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
        info = self.contacts.get(contact_name, {})
        for msg in info.get("history", []):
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
                        # Identificar se é grupo
                        info = self.contacts.get(contact_name, {})
                        if info.get("is_group", False):
                            self.send_group_message(contact_name, choice)
                        else:
                            # Enviar mensagem privada normal
                            self.send_encrypted_message(contact_name, choice)
                            # Adicionar ao histórico local
                            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                            info["history"].append({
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
                except Exception as e:
                    print(f"\n[-] Erro ao enviar mensagem: {e}")
        
        self.current_chat = None

    def handle_create_group(self):
        session = PromptSession()
        print("\n" + "-" * 30)
        try:
            group_name = session.prompt("Nome do grupo: ").strip()
            if not group_name:
                print("[-] Nome do grupo não pode ser vazio.")
                return

            print("Escolha os membros (apenas utilizadores individuais):")
            available_contacts = self.get_only_contacts()
            temp_mapping = {}
            for i, name in enumerate(available_contacts):
                print(f"{i+1}: {name}")
                temp_mapping[str(i+1)] = name
            
            choices_str = session.prompt("Membros (ex: 1, 2): ").strip()
            choices = choices_str.split(",")
            members = []
            for c in choices:
                c = c.strip()
                if c in temp_mapping:
                    members.append(temp_mapping[c])
            
            if members:
                self.send_packet(CreateGroupPacket(group_name, members))
                print(f"[+] Pedido de criação de grupo '{group_name}' enviado.")
            else:
                print("[-] Nenhum membro válido selecionado.")
        except KeyboardInterrupt:
            pass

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
                        case "g":
                            self.handle_create_group()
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
