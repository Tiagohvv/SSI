import sys
import os
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature

def derive_keys(password, salt):
    # Derivamos 64 bytes: 32 para AES-256 e 32 para HMAC-SHA256
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        iterations=100000,
    )
    keys = kdf.derive(password.encode())
    return keys[:32], keys[32:]

def encrypt_file(fich, password):
    salt = os.urandom(16)
    nonce = os.urandom(16)
    k_enc, k_mac = derive_keys(password, salt)
    
    with open(fich, 'rb') as f:
        data = f.read()
        
    # 1. Cifrar (CTR não precisa de padding)
    cipher = Cipher(algorithms.AES(k_enc), modes.CTR(nonce))
    encryptor = cipher.encryptor()
    ct = encryptor.update(data) + encryptor.finalize()
    
    # 2. Gerar MAC sobre Salt + Nonce + Criptograma (Encrypt-then-MAC)
    h = hmac.HMAC(k_mac, hashes.SHA256())
    h.update(salt + nonce + ct)
    tag = h.finalize()
    
    # Formato: SALT(16) | NONCE(16) | TAG(32) | CRYPTOGRAM(...)
    with open(fich + ".enc", "wb") as f:
        f.write(salt + nonce + tag + ct)
    print(f"Ficheiro {fich}.enc criado com sucesso.")

def decrypt_file(fich, password):
    with open(fich, 'rb') as f:
        file_content = f.read()
    
    # Extração dos componentes
    salt = file_content[:16]
    nonce = file_content[16:32]
    tag = file_content[32:64]
    ct = file_content[64:]
    
    k_enc, k_mac = derive_keys(password, salt)
    
    # 3. VERIFICAR INTEGRIDADE PRIMEIRO
    h = hmac.HMAC(k_mac, hashes.SHA256())
    h.update(salt + nonce + ct)
    
    try:
        h.verify(tag)
        print("Autenticação bem-sucedida! A decifrar...")
        
        # 4. Só deciframos se o MAC estiver correto
        cipher = Cipher(algorithms.AES(k_enc), modes.CTR(nonce))
        decryptor = cipher.decryptor()
        pt = decryptor.update(ct) + decryptor.finalize()
        
        with open(fich + ".dec", "wb") as f:
            f.write(pt)
            
    except InvalidSignature:
        print("ERRO: Integridade violada ou password incorreta! O ficheiro foi alterado.")
        sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Uso: python pbenc_aes_ctr_hmac.py <enc|dec> <fich> <password>")
        sys.exit(1)
        
    op, target_file, pwd = sys.argv[1], sys.argv[2], sys.argv[3]
    
    if op == "enc":
        encrypt_file(target_file, pwd)
    elif op == "dec":
        decrypt_file(target_file, pwd)