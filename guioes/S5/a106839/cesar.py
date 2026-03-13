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


def cesar(operation, key, message):
	shift = ord(key) - ord("A")
	if operation == "dec":
		shift = -shift

	processed = preproc(message)
	return "".join(shift_char(char, shift) for char in processed)


def validate_args(args):
	if len(args) != 4:
		raise ValueError("Uso: python3 cesar.py <enc|dec> <A-Z> <mensagem>")

	operation = args[1].lower()
	key = args[2].upper()
	message = args[3]

	if operation not in {"enc", "dec"}:
		raise ValueError("A operação deve ser 'enc' ou 'dec'.")

	if len(key) != 1 or not key.isalpha():
		raise ValueError("A chave deve ser uma única letra entre A e Z.")

	return operation, key, message


def main():
	try:
		operation, key, message = validate_args(sys.argv)
		print(cesar(operation, key, message))
	except ValueError as error:
		print(error)
		sys.exit(1)


if __name__ == "__main__":
	main()
