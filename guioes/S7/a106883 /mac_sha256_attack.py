import sys
import hashpumpy

def length_extension_attack(fich, ext_data):
    # 1. Ler o MAC original e a mensagem original
    try:
        with open(fich, 'rb') as f:
            original_message = f.read()
        with open(fich + ".mac", 'rb') as fmac:
            original_mac_hex = fmac.read().hex()
    except FileNotFoundError:
        print(f"Erro: Certifique-se que {fich} e {fich}.mac existem.")
        return

    # 2. O SHA256 usa chaves de 32 bytes (256 bits) conforme o enunciado anterior
    key_len = 32

    # 3. Realizar o ataque
    # hashpump retorna: (novo_mac_hex, mensagem_com_padding_e_extensao)
    new_mac_hex, new_message = hashpumpy.hashpump(
        original_mac_hex, 
        original_message, 
        ext_data.encode('utf-8'), 
        key_len
    )

    # 4. Gravar a nova mensagem estendida e o novo MAC forjado
    with open(fich + ".ext", 'wb') as fext:
        fext.write(new_message)
    
    with open(fich + ".ext.mac", 'wb') as fextmac:
        fextmac.write(bytes.fromhex(new_mac_hex))

    print(f"Ataque concluído com sucesso!")
    print(f"Nova mensagem gravada em: {fich}.ext")
    print(f"Novo MAC forjado gravado em: {fich}.ext.mac")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Uso: python mac_sha256_attack.py <fich> <ext>")
        sys.exit(1)

    length_extension_attack(sys.argv[1], sys.argv[2])