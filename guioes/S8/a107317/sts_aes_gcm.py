import os
from multiprocessing import Process, Pipe
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import dh, rsa, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- Funções Auxiliares de Serialização ---
def mkpair(x, y):
    return len(x).to_bytes(2, "little") + x + y

def unpair(xy):
    len_x = int.from_bytes(xy[:2], "little")
    return xy[2 : len_x + 2], xy[len_x + 2 :]

# --- Parâmetros DH (Públicos) ---
def get_dh_parameters():
    p_hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
    return dh.DHParameterNumbers(int(p_hex, 16), 2).parameters()

# --- Lógica de Validação de Certificado ---
def validate_cert(cert_bytes, ca_cert):
    cert = x509.load_pem_x509_certificate(cert_bytes)
    ca_cert.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes,
        padding.PKCS1v15(), cert.signature_hash_algorithm
    )
    return cert

def alice_process(conn):
    # 0. Carregar chaves e certificados
    with open("Alice.key", "rb") as f: alice_priv_rsa = serialization.load_pem_private_key(f.read(), None)
    with open("Alice.crt", "rb") as f: alice_cert_bytes = f.read()
    with open("CA.crt", "rb") as f: ca_cert = x509.load_pem_x509_certificate(f.read())

    # 1. Alice -> Bob : g^x
    dh_params = get_dh_parameters()
    alice_priv_dh = dh_params.generate_private_key()
    gx_bytes = alice_priv_dh.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    conn.send(gx_bytes)

    # 2. Bob -> Alice : gy, SigB(gy, gx), CertB
    msg2 = conn.recv()
    gy_bytes, remainder = unpair(msg2)
    sig_b, cert_b_bytes = unpair(remainder)
    
    # Validar Bob
    cert_b = validate_cert(cert_b_bytes, ca_cert)
    cert_b.public_key().verify(sig_b, gy_bytes + gx_bytes, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    
    # 3. Alice -> Bob : SigA(gx, gy), CertA
    sig_a = alice_priv_rsa.sign(gx_bytes + gy_bytes, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    conn.send(mkpair(sig_a, alice_cert_bytes))

    # 4. Acordo Final e AES-GCM
    shared_key = alice_priv_dh.exchange(serialization.load_der_public_key(gy_bytes))
    aes_key = HKDF(hashes.SHA256(), 32, None, b'sts').derive(shared_key)
    
    # Teste de envio cifrado
    aesgcm = AESGCM(aes_key)
    iv = os.urandom(12)
    ciphertext = aesgcm.encrypt(iv, b"Mensagem STS Segura", None)
    conn.send(iv + ciphertext)
    print("ALICE: Protocolo STS concluído e mensagem enviada.")

def bob_process(conn):
    with open("Bob.key", "rb") as f: bob_priv_rsa = serialization.load_pem_private_key(f.read(), None)
    with open("Bob.crt", "rb") as f: bob_cert_bytes = f.read()
    with open("CA.crt", "rb") as f: ca_cert = x509.load_pem_x509_certificate(f.read())

    # 1. Alice -> Bob : g^x
    gx_bytes = conn.recv()
    
    # 2. Bob -> Alice : gy, SigB(gy, gx), CertB
    dh_params = get_dh_parameters()
    bob_priv_dh = dh_params.generate_private_key()
    gy_bytes = bob_priv_dh.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    
    sig_b = bob_priv_rsa.sign(gy_bytes + gx_bytes, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    conn.send(mkpair(gy_bytes, mkpair(sig_b, bob_cert_bytes)))

    # 3. Alice -> Bob : SigA(gx, gy), CertA
    msg3 = conn.recv()
    sig_a, cert_a_bytes = unpair(msg3)
    
    # Validar Alice
    cert_a = validate_cert(cert_a_bytes, ca_cert)
    cert_a.public_key().verify(sig_a, gx_bytes + gy_bytes, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())

    # 4. Acordo Final e AES-GCM
    shared_key = bob_priv_dh.exchange(serialization.load_der_public_key(gx_bytes))
    aes_key = HKDF(hashes.SHA256(), 32, None, b'sts').derive(shared_key)
    
    # Receber mensagem cifrada
    data = conn.recv()
    iv, ciphertext = data[:12], data[12:]
    msg = AESGCM(aes_key).decrypt(iv, ciphertext, None)
    print(f"BOB: Mensagem recebida via STS: {msg.decode()}")

if __name__ == '__main__':
    parent_conn, child_conn = Pipe()
    p1 = Process(target=alice_process, args=(parent_conn,))
    p2 = Process(target=bob_process, args=(child_conn,))
    p1.start(); p2.start()
    p1.join(); p2.join()