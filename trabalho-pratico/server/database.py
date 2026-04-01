import sqlite3
import hashlib
import os


class Database:
    def __init__(self, db_name="server_data.db"):
        self.db_name = db_name
        self.conn = None
        self.open_connection()
        self.create_tables()

    def open_connection(self):
        """Abre a conexão com a base de dados SQLite."""
        try:
            self.conn = sqlite3.connect(self.db_name, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row  # Para aceder às colunas pelo nome
        except sqlite3.Error as e:
            print(f"[ERRO DB] Falha ao conectar: {e}")

    def create_tables(self):
        """Cria as tabelas necessárias se não existirem."""
        try:
            cursor = self.conn.cursor()

            # Tabela de Utilizadores
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash BLOB NOT NULL,
                    salt BLOB NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Tabela de Contactos (Relação muitos-para-muitos)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS contacts (
                    user_id INTEGER,
                    contact_id INTEGER,
                    PRIMARY KEY (user_id, contact_id),
                    FOREIGN KEY(user_id) REFERENCES users(id),
                    FOREIGN KEY(contact_id) REFERENCES users(id)
                )
            """)

            self.conn.commit()
        except sqlite3.Error as e:
            print(f"[ERRO DB] Falha ao criar tabelas: {e}")

    def _hash_password(self, password: str, salt: bytes = None) -> (bytes, bytes):
        """
        Gera um hash seguro da password usando PBKDF2.
        Se nenhum salt for fornecido, gera um novo.
        Retorna (hash, salt).
        """
        if salt is None:
            salt = os.urandom(32)  # Gera um salt aleatório de 32 bytes

        # PBKDF2 com SHA256, 100.000 iterações -> Padrão seguro atual
        pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
        return pwd_hash, salt

    def register_user(self, username, password) -> bool:
        """
        Regista um novo utilizador. Retorna True se sucesso, False se o username já existir.
        """
        pwd_hash, salt = self._hash_password(password)

        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
                (username, pwd_hash, salt),
            )
            self.conn.commit()
            print(f"[DB] Utilizador registado: {username}")
            return True
        except sqlite3.IntegrityError:
            return False  # Username já existe
        except sqlite3.Error as e:
            print(f"[ERRO DB] Registo falhou: {e}")
            return False

    def authenticate_user(self, username, password) -> bool:
        """
        Verifica se o username e password correspondem.
        """
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT password_hash, salt FROM users WHERE username = ?", (username,)
        )
        row = cursor.fetchone()

        if row is None:
            return False  # Utilizador não encontrado

        stored_hash = row["password_hash"]
        stored_salt = row["salt"]

        # Recalcula o hash da password fornecida usando o mesmo salt armazenado
        new_hash, _ = self._hash_password(password, stored_salt)

        return new_hash == stored_hash

    def add_contact(self, username, contact_username) -> bool:
        """
        Adiciona 'contact_username' à lista de contactos de 'username'.
        """
        user_id = self.get_user_id(username)
        contact_id = self.get_user_id(contact_username)

        if not user_id or not contact_id:
            return False  # Um dos utilizadores não existe

        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT OR IGNORE INTO contacts (user_id, contact_id) VALUES (?, ?)",
                (user_id, contact_id),
            )
            self.conn.commit()
            return True
        except sqlite3.Error as e:
            print(f"[ERRO DB] Adicionar contacto falhou: {e}")
            return False

    def get_contacts(self, username) -> list:
        """
        Retorna uma lista de nomes de utilizadores que são contactos de 'username'.
        """
        user_id = self.get_user_id(username)
        if not user_id:
            return []

        cursor = self.conn.cursor()
        query = """
            SELECT u.username 
            FROM users u
            JOIN contacts c ON u.id = c.contact_id
            WHERE c.user_id = ?
        """
        cursor.execute(query, (user_id,))
        rows = cursor.fetchall()
        return [row["username"] for row in rows]

    def get_user_id(self, username):
        """Helper para obter ID pelo nome"""
        cursor = self.conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return row["id"] if row else None

    def close(self):
        if self.conn:
            self.conn.close()
