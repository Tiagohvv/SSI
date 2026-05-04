import sys
import hashlib
import os

def setup(fkey):
    # Gera 32 bytes
    key = os.urandom(32)
    with open(fkey, 'wb') as f:
        f.write(key)
    print(f"Chave gerada e guardada em: {fkey}")

def compute_mac(fich, fkey):
    with open(fkey, 'rb') as fk, open(fich, 'rb') as fm:
        key = fk.read()
        message = fm.read()
    
    # Prefix-MAC: H(k || m)
    h = hashlib.sha256()
    h.update(key)
    h.update(message)
    mac = h.digest()
    
    # Grava em <fich>.mac
    with open(fich + ".mac", 'wb') as fmac:
        fmac.write(mac)
    print(f"MAC gravado em: {fich}.mac")
    
def verify_mac(fich, fkey):
    try:
        with open(fkey, 'rb') as fk, open(fich, 'rb') as fm, open(fich + ".mac", 'rb') as fmac:
            key = fk.read()
            message = fm.read()
            stored_mac = fmac.read()
            
        # Recalcula o MAC
        h = hashlib.sha256()
        h.update(key)
        h.update(message)
        current_mac = h.digest()
        
        # Compara (usando hmac.compare_digest para evitar side-channels, se preferir)
        is_valid = (current_mac == stored_mac)
        print(is_valid)
        return is_valid
    except FileNotFoundError:
        print(False)
        return False

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Uso: python mac_sha256.py <setup|mac|ver> <args...>")
        sys.exit(1)

    op = sys.argv[1]
    
    if op == "setup":
        setup(sys.argv[2])
    elif op == "mac" and len(sys.argv) == 4:
        compute_mac(sys.argv[2], sys.argv[3])
    elif op == "ver" and len(sys.argv) == 4:
        verify_mac(sys.argv[2], sys.argv[3])
    else:
        print("Argumentos inválidos.")