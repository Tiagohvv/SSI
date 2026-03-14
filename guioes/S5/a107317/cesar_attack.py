import sys
from cesar import cesar, preproc


def cesar_attack(ciphertext, words):
    for key in (chr(i) for i in range(ord("A"), ord("Z") + 1)):
        plaintext = cesar("dec", key, ciphertext)
        
        if any(word in plaintext for word in words):
            return key, plaintext

    return None, None


def validate_args(args):
    if len(args) < 3:
        raise ValueError("Uso: python3 cesar_attack.py <criptograma> <palavra1> [<palavra2> ...]")
    
    ciphertext = args[1]
    words = [preproc(word) for word in args[2:]]  
    return ciphertext, words


def main():
    try:
        ciphertext, words = validate_args(sys.argv)
        key, plaintext = cesar_attack(ciphertext, words)
        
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