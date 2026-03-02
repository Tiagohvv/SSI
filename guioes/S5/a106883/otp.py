import sys
import os
import random

def bad_prng(n):
    random.seed(random.randbytes(2))
    return random.randbytes(n)


def generate_key(num_bytes, key_file):
    key = bad_prng(num_bytes)
    with open(key_file, "wb") as f:
        f.write(key)


def xor_bytes(data, key):
    return bytes([data[i] ^ key[i] for i in range(len(data))])


def encrypt(message_file, key_file):
    with open(message_file, "rb") as mf, open(key_file, "rb") as kf:
        message = mf.read()
        key = kf.read()

        if len(key) < len(message):
            raise ValueError("A chave deve ser pelo menos do mesmo tamanho que a mensagem.")

        ciphertext = xor_bytes(message, key[:len(message)])

    enc_file = f"{message_file}.enc"
    with open(enc_file, "wb") as ef:
        ef.write(ciphertext)
    print(f"Mensagem cifrada salva em: {enc_file}")


def decrypt(cipher_file, key_file):
    with open(cipher_file, "rb") as cf, open(key_file, "rb") as kf:
        ciphertext = cf.read()
        key = kf.read()

        if len(key) < len(ciphertext):
            raise ValueError("A chave deve ser pelo menos do mesmo tamanho que o criptograma.")

        plaintext = xor_bytes(ciphertext, key[:len(ciphertext)])

    dec_file = f"{cipher_file}.dec"
    with open(dec_file, "wb") as df:
        df.write(plaintext)
    print(f"Mensagem decifrada salva em: {dec_file}")


def main():
    if len(sys.argv) < 2:
        print("Uso: python3 otp.py <setup|enc|dec> ...")
        sys.exit(1)

    command = sys.argv[1]

    try:
        if command == "setup":
            if len(sys.argv) != 4:
                raise ValueError("Uso: python3 otp.py setup <num_bytes> <key_file>")
            num_bytes = int(sys.argv[2])
            key_file = sys.argv[3]
            generate_key(num_bytes, key_file)

        elif command == "enc":
            if len(sys.argv) != 4:
                raise ValueError("Uso: python3 otp.py enc <message_file> <key_file>")
            message_file = sys.argv[2]
            key_file = sys.argv[3]
            encrypt(message_file, key_file)

        elif command == "dec":
            if len(sys.argv) != 4:
                raise ValueError("Uso: python3 otp.py dec <cipher_file> <key_file>")
            cipher_file = sys.argv[2]
            key_file = sys.argv[3]
            decrypt(cipher_file, key_file)

        else:
            raise ValueError("Comando inválido. Use 'setup', 'enc' ou 'dec'.")

    except ValueError as e:
        print(e)
        sys.exit(1)


if __name__ == "__main__":
    main()