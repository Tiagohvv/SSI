import sqlite3
import hashlib
import os
import threading


class Database:
    def __init__(self, db_name="server_data.db"):
        self.db_name = db_name
        self.conn = None
        self.lock = threading.Lock()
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

            # Tabelas de Grupos
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    owner_id INTEGER,
                    FOREIGN KEY(owner_id) REFERENCES users(id)
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS group_members (
                    group_id INTEGER,
                    user_id INTEGER,
                    PRIMARY KEY (group_id, user_id),
                    FOREIGN KEY(group_id) REFERENCES groups(id),
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
            """)

            # Tabela de Contactos
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS contacts (
                    user_id INTEGER,
                    contact_user_id INTEGER,
                    PRIMARY KEY (user_id, contact_user_id),
                    FOREIGN KEY(user_id) REFERENCES users(id),
                    FOREIGN KEY(contact_user_id) REFERENCES users(id)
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

        with self.lock:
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
        with self.lock:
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
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "UPDATE users SET certificate = ? WHERE username = ?", (cert_bytes, username)
            )
            self.conn.commit()

    def get_user_certificate(self, username):
        """Recupera o certificado de um utilizador da BD."""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT certificate FROM users WHERE username = ?", (username,)
            )
            row = cursor.fetchone()
            return row["certificate"] if row else None


    def get_user_id(self, username):
        """Helper para obter ID pelo nome"""
        with self.lock:
            return self.get_user_id_internal(username)

    def get_user_id_internal(self, username, cursor=None):
        """Versão interna sem lock para uso em métodos já bloqueados."""
        if cursor is None:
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

        with self.lock:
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

        with self.lock:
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
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM one_time_prekeys WHERE user_id = ?", (user_id,))
            return cursor.fetchone()[0]

    def get_all_opk_counts(self):
        """Retorna um dicionário com o username e a contagem de OPKs para todos os utilizadores."""
        with self.lock:
            try:
                cursor = self.conn.cursor()
                cursor.execute("""
                    SELECT u.username, COUNT(o.id) as count
                    FROM users u
                    LEFT JOIN one_time_prekeys o ON u.id = o.user_id
                    GROUP BY u.username
                """)
                return {row["username"]: row["count"] for row in cursor.fetchall()}
            except sqlite3.Error as e:
                print(f"[ERRO DB] Falha ao obter contagem de OPKs: {e}")
                return {}

    def create_group(self, name, owner_username, member_usernames) -> int | None:
        """Cria um grupo e adiciona os membros. Retorna o group_id."""
        owner_id = self.get_user_id(owner_username)
        if not owner_id: return None
        
        with self.lock:
            try:
                cursor = self.conn.cursor()
                cursor.execute("INSERT INTO groups (name, owner_id) VALUES (?, ?)", (name, owner_id))
                group_id = cursor.lastrowid
                
                # Adicionar todos os membros (incluindo o dono)
                all_members = set(member_usernames + [owner_username])
                for m_name in all_members:
                    m_id = self.get_user_id_internal(m_name, cursor) # Usar versão que aceita cursor
                    if m_id:
                        cursor.execute("INSERT INTO group_members (group_id, user_id) VALUES (?, ?)", (group_id, m_id))
                
                self.conn.commit()
                return group_id
            except Exception as e:
                print(f"[ERRO DB] Falha ao criar grupo: {e}")
                return None

    def get_group_members(self, group_id) -> list[str]:
        """Retorna a lista de nomes de utilizadores num grupo."""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT u.username FROM users u 
                JOIN group_members gm ON u.id = gm.user_id 
                WHERE gm.group_id = ?
            """, (group_id,))
            return [row["username"] for row in cursor.fetchall()]

    def get_user_groups(self, username) -> list[dict]:
        """Retorna os grupos a que um utilizador pertence."""
        user_id = self.get_user_id(username)
        if not user_id: return []
        
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute("""
                SELECT g.id, g.name FROM groups g
                JOIN group_members gm ON g.id = gm.group_id
                WHERE gm.user_id = ?
            """, (user_id,))
            return [dict(row) for row in cursor.fetchall()]

    def add_contact(self, username: str, contact_username: str) -> bool:
        """Adiciona um contacto à lista do utilizador."""
        user_id = self.get_user_id(username)
        contact_id = self.get_user_id(contact_username)
        if not user_id or not contact_id:
            return False

        with self.lock:
            try:
                cursor = self.conn.cursor()
                cursor.execute(
                    "INSERT OR IGNORE INTO contacts (user_id, contact_user_id) VALUES (?, ?)",
                    (user_id, contact_id),
                )
                self.conn.commit()
                return True
            except sqlite3.Error as e:
                print(f"[ERRO DB] Falha ao adicionar contacto: {e}")
                return False

    def get_contacts(self, username: str) -> list[str]:
        """Retorna a lista de contactos de um utilizador."""
        user_id = self.get_user_id(username)
        if not user_id:
            return []

        with self.lock:
            try:
                cursor = self.conn.cursor()
                cursor.execute(
                    """
                    SELECT u.username FROM users u
                    JOIN contacts c ON u.id = c.contact_user_id
                    WHERE c.user_id = ?
                    """,
                    (user_id,),
                )
                return [row["username"] for row in cursor.fetchall()]
            except sqlite3.Error as e:
                print(f"[ERRO DB] Falha ao obter contactos: {e}")
                return []
