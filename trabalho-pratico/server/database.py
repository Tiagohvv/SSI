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
                    certificate BLOB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)


            # Tabela de X3DH Prekeys
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS prekeys (
                    user_id INTEGER PRIMARY KEY,
                    ik_bytes BLOB NOT NULL,
                    spk_bytes BLOB NOT NULL,
                    spk_signature BLOB NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
            """)

            # Tabela de One-Time Prekeys
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS one_time_prekeys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    opk_bytes BLOB NOT NULL UNIQUE,
                    FOREIGN KEY(user_id) REFERENCES users(id)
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

    def save_user_certificate(self, username, cert_bytes):
        """Guarda o certificado de um utilizador na BD."""
        cursor = self.conn.cursor()
        cursor.execute(
            "UPDATE users SET certificate = ? WHERE username = ?", (cert_bytes, username)
        )
        self.conn.commit()

    def get_user_certificate(self, username):
        """Recupera o certificado de um utilizador da BD."""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT certificate FROM users WHERE username = ?", (username,)
        )
        row = cursor.fetchone()
        return row["certificate"] if row else None


    def get_user_id(self, username):
        """Helper para obter ID pelo nome"""
        cursor = self.conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return row["id"] if row else None

    def update_prekeys(self, username, ik_bytes, spk_bytes, spk_signature, opks_bytes):
        """
        Atualiza as prekeys de um utilizador.
        """
        user_id = self.get_user_id(username)
        if not user_id:
            return False

        try:
            cursor = self.conn.cursor()
            # Inserir ou substituir prekeys de longo/médio prazo
            cursor.execute(
                "INSERT OR REPLACE INTO prekeys (user_id, ik_bytes, spk_bytes, spk_signature) VALUES (?, ?, ?, ?)",
                (user_id, ik_bytes, spk_bytes, spk_signature),
            )

            # Inserir One-Time Prekeys
            for opk in opks_bytes:
                cursor.execute(
                    "INSERT OR IGNORE INTO one_time_prekeys (user_id, opk_bytes) VALUES (?, ?)",
                    (user_id, opk),
                )
            self.conn.commit()
            return True
        except sqlite3.Error as e:
            print(f"[ERRO DB] Falha ao atualizar prekeys: {e}")
            return False

    def get_prekey_bundle(self, username):
        """
        Obtém um bundle de prekeys para um utilizador.
        Remove a One-Time Prekey usada da base de dados.
        """
        user_id = self.get_user_id(username)
        if not user_id:
            return None

        try:
            cursor = self.conn.cursor()
            # Obter IK e SPK
            cursor.execute(
                "SELECT ik_bytes, spk_bytes, spk_signature FROM prekeys WHERE user_id = ?",
                (user_id,),
            )
            row = cursor.fetchone()
            if not row:
                return None

            ik_bytes = row["ik_bytes"]
            spk_bytes = row["spk_bytes"]
            spk_signature = row["spk_signature"]

            # Obter uma OPK (e remover)
            cursor.execute(
                "SELECT id, opk_bytes FROM one_time_prekeys WHERE user_id = ? LIMIT 1",
                (user_id,),
            )
            opk_row = cursor.fetchone()
            opk_bytes = None
            if opk_row:
                opk_id = opk_row["id"]
                opk_bytes = opk_row["opk_bytes"]
                cursor.execute("DELETE FROM one_time_prekeys WHERE id = ?", (opk_id,))

            self.conn.commit()
            return {
                "ik_bytes": ik_bytes,
                "spk_bytes": spk_bytes,
                "spk_signature": spk_signature,
                "opk_bytes": opk_bytes,
            }
        except sqlite3.Error as e:
            print(f"[ERRO DB] Falha ao obter bundle: {e}")
            return None

    def close(self):
        if self.conn:
            self.conn.close()
    def get_opk_count(self, username):
        """Conta quantas OPKs restam para um utilizador."""
        user_id = self.get_user_id(username)
        if not user_id:
            return 0
        cursor = self.conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM one_time_prekeys WHERE user_id = ?", (user_id,))
        return cursor.fetchone()[0]
