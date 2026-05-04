import os
from multiprocessing import Process, Pipe
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Função auxiliar para obter os parâmetros DH (os mesmos do exercício anterior)
def get_dh_parameters():
    p_hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
    p = int(p_hex, 16)
    g = 2
    return dh.DHParameterNumbers(p, g).parameters()

def derive_key(shared_key):
    # HKDF: Transforma o segredo DH em uma chave de 32 bytes (256 bits) para AES
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None, # Em um cenário real, um salt público aumentaria a segurança
        info=b'dh_aes_gcm_handshake',
    ).derive(shared_key)

def alice_process(conn):
    parameters = get_dh_parameters()
    priv = parameters.generate_private_key()
    pub_bytes = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    # --- Troca de Chaves ---
    conn.send(pub_bytes)
    bob_pub_bytes = conn.recv()
    bob_pub = serialization.load_der_public_key(bob_pub_bytes)
    shared_key = priv.exchange(bob_pub)
    
    # --- Derivação da Chave Simétrica ---
    aes_key = derive_key(shared_key)
    print(f"ALICE: Chave derivada: {aes_key.hex()}")

    # --- Cifragem com AES-GCM ---
    message = b"Ola Bob! Esta e uma mensagem secreta via Diffie-Hellman."
    aesgcm = AESGCM(aes_key)
    iv = os.urandom(12) # GCM recomenda 12 bytes de IV
    ciphertext = aesgcm.encrypt(iv, message, None) # O tag é concatenado automaticamente
    
    # Enviamos IV + Ciphertext (que inclui o Tag no final)
    conn.send(iv + ciphertext)

def bob_process(conn):
    parameters = get_dh_parameters()
    priv = parameters.generate_private_key()
    
    # --- Troca de Chaves ---
    alice_pub_bytes = conn.recv()
    alice_pub = serialization.load_der_public_key(alice_pub_bytes)
    pub_bytes = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    conn.send(pub_bytes)
    shared_key = priv.exchange(alice_pub)

    # --- Derivação da Chave Simétrica ---
    aes_key = derive_key(shared_key)
    print(f"BOB  : Chave derivada: {aes_key.hex()}")

    # --- Decifragem ---
    received_data = conn.recv()
    iv = received_data[:12]
    ciphertext = received_data[12:]
    
    aesgcm = AESGCM(aes_key)
    try:
        decrypted_message = aesgcm.decrypt(iv, ciphertext, None)
        print(f"BOB  : Mensagem recebida: {decrypted_message.decode()}")
    except Exception as e:
        print("BOB  : Falha na autenticação ou decifragem!")

if __name__ == '__main__':
    parent_conn, child_conn = Pipe()
    p1 = Process(target=alice_process, args=(parent_conn,))
    p2 = Process(target=bob_process, args=(child_conn,))
    p1.start(); p2.start()
    p1.join(); p2.join()