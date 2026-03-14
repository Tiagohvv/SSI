import sys
from cesar import cesar, preproc


def split_into_slices(ciphertext, key_length):
    slices = ['' for _ in range(key_length)]
    for i, char in enumerate(ciphertext):
        slices[i % key_length] += char
    return slices


def attack_slices(slices, words):
    key = []
    for slice in slices:
        for k in (chr(i) for i in range(ord("A"), ord("Z") + 1)):
            plaintext = cesar("dec", k, slice)
            if any(word in plaintext for word in words):
                key.append(k)
                break
        else:
            return None 
    return ''.join(key)


def vigenere_attack(key_length, ciphertext, words):
    ciphertext = preproc(ciphertext)
    slices = split_into_slices(ciphertext, key_length)
    key = attack_slices(slices, words)
    if key:
        plaintext = ''.join(
            cesar("dec", key[i % len(key)], char)
            for i, char in enumerate(ciphertext)
        )
        return key, plaintext
    return None, None


def validate_args(args):
    if len(args) < 4:
        raise ValueError("Uso: python3 vigenere_attack.py <tamanho-chave> <criptograma> <palavra1> [<palavra2> ...]")
    
    try:
        key_length = int(args[1])
        if key_length <= 0:
            raise ValueError
    except ValueError:
        raise ValueError("O tamanho da chave deve ser um número inteiro positivo.")
    
    ciphertext = args[2]
    words = [preproc(word) for word in args[3:]] 
    return key_length, ciphertext, words


def main():
    try:
        key_length, ciphertext, words = validate_args(sys.argv)
        key, plaintext = vigenere_attack(key_length, ciphertext, words)
        
        if key and plaintext:
            print(key)
            print(plaintext)
        else:
            print("") 
    except ValueError as error:
        print(error)
        sys.exit(1)


if __name__ == "__main__":
    main()