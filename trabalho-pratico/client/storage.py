import os
import json
import base64
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

BASE_DIR = "client/clientsFolder"

ROOT_CA_FILENAME = "root_ca.crt"
KEY_FILENAME = "client.key"
CERT_FILENAME = "client.crt"
CONTACTS_FILENAME = "contacts.json"
SPK_FILENAME = "spk.key"
OPKS_FILENAME = "opks.json"

def get_user_dir(username: str | None, pid: int | None = None) -> str:
    """Retorna o directório de dados para um utilizador específico"""
    if username:
        return os.path.join(BASE_DIR, username)
    return os.path.join(BASE_DIR, f"instance_{pid or os.getpid()}_{int(time.time())}")


def get_key_path(user_dir: str) -> str:
    return os.path.join(user_dir, KEY_FILENAME)


def get_cert_path(user_dir: str) -> str:
    return os.path.join(user_dir, CERT_FILENAME)


def get_root_ca_path() -> str:
    return os.path.join(BASE_DIR, ROOT_CA_FILENAME)


def get_contacts_path(user_dir: str) -> str:
    return os.path.join(user_dir, CONTACTS_FILENAME)


def get_spk_path(user_dir: str) -> str:
    return os.path.join(user_dir, SPK_FILENAME)


def get_opks_path(user_dir: str) -> str:
    return os.path.join(user_dir, OPKS_FILENAME)

def load_contacts(contacts_path: str | None) -> dict[str, list[dict]]:
    """Carrega o dicionário de contactos a partir de *contacts_path*"""
    if contacts_path and os.path.exists(contacts_path):
        try:
            with open(contacts_path, "r") as f:
                return json.load(f)
        except Exception as e:
            print(f"[-] Erro ao carregar contactos: {e}")
    return {}


def save_contacts(contacts_path: str | None, contacts: dict[str, list[dict]]) -> None:
    """Persiste o dicionário *contacts* em *contacts_path*"""
    if not contacts_path:
        return
    try:
        os.makedirs(os.path.dirname(contacts_path), exist_ok=True)
        with open(contacts_path, "w") as f:
            json.dump(contacts, f)
    except Exception as e:
        # Usar print simples — debug_print não está disponível aqui
        print(f"[-] Erro ao guardar contactos: {e}")

def load_spk(spk_path: str, x3dh_manager) -> object | None:
    """Lê e devolve a Signed Prekey privada de *spk_path*"""
    try:
        with open(spk_path, "rb") as f:
            return x3dh_manager.deserialize_private_key(f.read())
    except FileNotFoundError:
        return None


def save_spk(spk_path: str, spk_priv, x3dh_manager) -> None:
    """Serializa e guarda a Signed Prekey privada em *spk_path*"""
    os.makedirs(os.path.dirname(spk_path), exist_ok=True)
    with open(spk_path, "wb") as f:
        f.write(x3dh_manager.serialize_private_key(spk_priv))


def load_opks(opks_path: str, x3dh_manager) -> dict[bytes, object]:
    """Carrega o mapa de One-Time Prekeys (public_bytes → private_key)"""
    opks: dict[bytes, object] = {}
    if not os.path.exists(opks_path):
        return opks
    try:
        with open(opks_path, "r") as f:
            opks_data = json.load(f)
        for pub_b64, priv_pem in opks_data.items():
            pub_bytes = base64.b64decode(pub_b64)
            opks[pub_bytes] = x3dh_manager.deserialize_private_key(priv_pem.encode())
    except Exception as e:
        print(f"[-] Erro ao carregar OPKs: {e}")
    return opks


def save_opks(opks_path: str, opks_priv: dict[bytes, object], x3dh_manager) -> None:
    """Serializa e guarda o mapa de One-Time Prekeys em *opks_path*."""
    opks_data = {}
    for pub_bytes, priv_key in opks_priv.items():
        pub_b64 = base64.b64encode(pub_bytes).decode()
        priv_pem = x3dh_manager.serialize_private_key(priv_key).decode()
        opks_data[pub_b64] = priv_pem
    with open(opks_path, "w") as f:
        json.dump(opks_data, f, indent=4)

def load_root_ca(root_ca_path: str) -> object | None:
    """Carrega o certificado CA raiz. Retorna None se o ficheiro não existir."""
    try:
        with open(root_ca_path, "rb") as f:
            return x509.load_pem_x509_certificate(f.read())
    except FileNotFoundError:
        return None


def save_certificate(cert_path: str, cert_bytes: bytes) -> None:
    """Guarda o certificado PEM em *cert_path*"""
    cert_dir = os.path.dirname(cert_path)
    if cert_dir:
        os.makedirs(cert_dir, exist_ok=True)
    with open(cert_path, "wb") as f:
        f.write(cert_bytes)
    try:
        os.chmod(cert_path, 0o644)
    except Exception:
        pass


def load_private_key(key_path: str) -> object | None:
    """Lê e devolve a chave privada PEM de *key_path*"""
    try:
        with open(key_path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        return None


def save_private_key(key_path: str, private_key) -> None:
    """Serializa e guarda a chave privada PEM em *key_path*"""
    key_dir = os.path.dirname(key_path)
    if key_dir:
        os.makedirs(key_dir, exist_ok=True)
    with open(key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    try:
        os.chmod(key_path, 0o600)
    except Exception:
        pass
