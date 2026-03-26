from multiprocessing import Process, Pipe
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh

# 1. Definição dos parâmetros (p e g) fornecidos
# Estes valores são públicos. Alice e Bob devem usar os mesmos.
def get_dh_parameters():
    p_hex = """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B
    80DC1CD1 29024E08 8A67CC74 020BBEA6 3B139B22
    514A0879 8E3404DD EF9519B3 CD3A431B 302B0A6D
    F25F1437 4FE1356D 6D51C245 E485B576 625E7EC6
    F44C42E9 A637ED6B 0BFF5CB6 F406B7ED EE386BFB
    5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8
    FD24CF5F 83655D23 DCA3AD96 1C62F356 208552BB
    9ED52907 7096966D 670C354E 4ABC9804 F1746C08
    CA18217C 32905E46 2E36CE3B E39E772C 180E8603
    9B2783A2 EC07A28F B5C55DF0 6F4C52C9 DE2BCBF6
    95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
    """
    p = int("".join(p_hex.split()), 16)
    g = 2
    # Criamos o objeto de parâmetros que a biblioteca exige
    return dh.DHParameterNumbers(p, g).parameters()

def alice_process(conn):
    parameters = get_dh_parameters()
    
    # Gera a chave privada de Alice (o 'x' secreto)
    alice_private_key = parameters.generate_private_key()
    
    # Obtém a chave pública (o 'g^x' que será enviado)
    alice_public_key = alice_private_key.public_key()
    
    # SERIALIZAÇÃO: Transforma o objeto da chave pública em BYTES (formato DER)
    alice_public_bytes = alice_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    # 1. Envia g^x para Bob
    conn.send(alice_public_bytes)
    
    # 2. Recebe g^y de Bob
    bob_public_bytes = conn.recv()
    
    # DESERIALIZAÇÃO: Transforma os bytes recebidos de volta em um objeto de chave
    bob_public_key = serialization.load_der_public_key(bob_public_bytes)
    
    # 3. Calcula o segredo K = (g^y)^x
    shared_key = alice_private_key.exchange(bob_public_key)
    
    print(f"ALICE: Chave K (primeiros 16 bytes): {shared_key.hex()[:32]}...")

def bob_process(conn):
    parameters = get_dh_parameters()
    
    # Gera a chave privada de Bob (o 'y' secreto)
    bob_private_key = parameters.generate_private_key()
    bob_public_key = bob_private_key.public_key()
    
    # 1. Recebe g^x de Alice
    alice_public_bytes = conn.recv()
    alice_public_key = serialization.load_der_public_key(alice_public_bytes)
    
    # 2. Envia g^y para Alice (serializado)
    bob_public_bytes = bob_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    conn.send(bob_public_bytes)
    
    # 3. Calcula o segredo K = (g^x)^y
    shared_key = bob_private_key.exchange(alice_public_key)
    
    print(f"BOB  : Chave K (primeiros 16 bytes): {shared_key.hex()[:32]}...")

if __name__ == '__main__':
    parent_conn, child_conn = Pipe()
    p1 = Process(target=alice_process, args=(parent_conn,))
    p2 = Process(target=bob_process, args=(child_conn,))
    p1.start(); p2.start()
    p1.join(); p2.join()