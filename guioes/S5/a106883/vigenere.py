import sys


def preproc(text):
	letters = []
	for char in text:
		if char.isalpha():
			letters.append(char.upper())
	return "".join(letters)


def shift_char(char, shift):
	base = ord("A")
	return chr((ord(char) - base + shift) % 26 + base)

def vigenere(operation, key, message):
    processed = preproc(message)
    key = preproc(key)
    key_length = len(key)
    result = []

    for i, char in enumerate(processed):
        shift = ord(key[i % key_length]) - ord("A")
        if operation == "dec":
            shift = -shift
        result.append(shift_char(char, shift))

    return "".join(result)

def validate_args(args):
	if len(args) != 4:
		raise ValueError("Uso: python3 vigenere.py <enc|dec> <chave> <mensagem>")

	operation = args[1].lower()
	key = args[2].upper()
	message = args[3]

	if operation not in {"enc", "dec"}:
		raise ValueError("A operação deve ser 'enc' ou 'dec'.")

	if not key.isalpha():
		raise ValueError("A chave deve ser uma palavra composta apenas por letras.")

	return operation, key, message


def main():
	try:
		operation, key, message = validate_args(sys.argv)
		print(vigenere(operation, key, message))
	except ValueError as error:
		print(error)
		sys.exit(1)


if __name__ == "__main__":
	main()
