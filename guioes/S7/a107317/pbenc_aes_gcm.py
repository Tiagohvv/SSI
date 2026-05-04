import sys
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def derive_key(password, salt):
    # Para AES-GCM, 32 bytes (256 bits) é o ideal
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(password.encode())

def encrypt_file(fich, password):
    salt = os.urandom(16)
    nonce = os.urandom(12) # GCM recomenda nonces de 12 bytes
    key = derive_key(password, salt)
    
    with open(fich, 'rb') as f:
        data = f.read()
    
    # Inicializa o motor AES-GCM
    aesgcm = AESGCM(key)
    
    # O GCM concatena a Tag ao final do criptograma automaticamente
    ct = aesgcm.encrypt(nonce, data, None) # None = sem dados associados extras
    
    # Estrutura: SALT(16) | NONCE(12) | CT+TAG(...)
    with open(fich + ".enc", "wb") as f:
        f.write(salt + nonce + ct)
    print(f"Ficheiro {fich}.enc criado com AES-GCM.")

def decrypt_file(fich, password):
    if not fich.endswith(".enc"):
        print("Aviso: O ficheiro deve terminar em .enc")
        
    with open(fich, 'rb') as f:
        file_content = f.read()
    
    salt = file_content[:16]
    nonce = file_content[16:28] # 16 + 12 = 28
    ct = file_content[28:]
    
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    
    try:
        # O decrypt verifica a Tag automaticamente. 
        # Se um único bit foi alterado, lança InvalidTag.
        pt = aesgcm.decrypt(nonce, ct, None)
        
        out_name = fich.replace(".enc", ".dec")
        with open(out_name, "wb") as f:
            f.write(pt)
        print(f"Sucesso! Conteúdo recuperado em {out_name}")
            
    except InvalidTag:
        print("ERRO: Falha na autenticação! Dados corrompidos ou password errada.")
        sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Uso: python pbenc_aes_gcm.py <enc|dec> <fich> <password>")
        sys.exit(1)
        
    op, target_file, pwd = sys.argv[1], sys.argv[2], sys.argv[3]
    
    if op == "enc":
        encrypt_file(target_file, pwd)
    elif op == "dec":
        decrypt_file(target_file, pwd)