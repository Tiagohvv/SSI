import sys
import os


def parse_bytes_arg(arg: str) -> bytes:
    if arg.startswith("0x") or arg.startswith("0X"):
        hex_str = arg[2:]
        if len(hex_str) % 2 != 0:
            hex_str = "0" + hex_str
        return bytes.fromhex(hex_str)
    else:
        return arg.encode("utf-8")


def chacha20_integrity_attack(fctxt: str, pos: int, ptxt_at_pos: bytes, new_ptxt_at_pos: bytes) -> None:
    if len(ptxt_at_pos) != len(new_ptxt_at_pos):
        print(
            f"[!] Error: <ptxtAtPos> ({len(ptxt_at_pos)} bytes) and "
            f"<newPtxtAtPos> ({len(new_ptxt_at_pos)} bytes) must have the same length."
        )
        sys.exit(1)
        
    with open(fctxt, "rb") as f:
        ciphertext = bytearray(f.read())

    total_len = len(ciphertext)
    attack_len = len(ptxt_at_pos)

    if pos + attack_len > total_len:
        print(
            f"[!] Error: position {pos} + fragment length {attack_len} "
            f"exceeds ciphertext length {total_len}."
        )
        sys.exit(1)

    print(f"[*] Ciphertext file   : {fctxt} ({total_len} bytes)")
    print(f"[*] Attack position   : {pos}")
    print(f"[*] Known plaintext   : {ptxt_at_pos!r}  (hex: {ptxt_at_pos.hex()})")
    print(f"[*] Desired plaintext : {new_ptxt_at_pos!r}  (hex: {new_ptxt_at_pos.hex()})")

    for i in range(attack_len):
        ciphertext[pos + i] ^= ptxt_at_pos[i] ^ new_ptxt_at_pos[i]

    output_file = fctxt + ".attck"
    with open(output_file, "wb") as f:
        f.write(ciphertext)

    print(f"[+] Manipulated ciphertext saved to: {output_file}")


def main():
    if len(sys.argv) != 5:
        print("Usage: python chacha20_int_attck.py <fctxt> <pos> <ptxtAtPos> <newPtxtAtPos>")
        print()
        print("  <fctxt>        Path to the ciphertext file")
        print("  <pos>          Byte position of the known plaintext (integer)")
        print("  <ptxtAtPos>    Known plaintext at <pos> (string or hex, e.g. 0x41)")
        print("  <newPtxtAtPos> Desired plaintext at <pos> (string or hex)")
        print()
        print("Example:")
        print('  python chacha20_int_attck.py msg.enc 7 "Alice" "Zz123"')
        print('  python chacha20_int_attck.py msg.enc 0 0x48656c6c6f 0x576f726c64')
        sys.exit(1)

    fctxt = sys.argv[1]
    pos_str = sys.argv[2]
    ptxt_arg = sys.argv[3]
    new_ptxt_arg = sys.argv[4]

    if not os.path.isfile(fctxt):
        print(f"[!] Error: file '{fctxt}' not found.")
        sys.exit(1)

    try:
        pos = int(pos_str)
        if pos < 0:
            raise ValueError("Position must be non-negative.")
    except ValueError as e:
        print(f"[!] Error parsing <pos>: {e}")
        sys.exit(1)

    ptxt_at_pos = parse_bytes_arg(ptxt_arg)
    new_ptxt_at_pos = parse_bytes_arg(new_ptxt_arg)

    chacha20_integrity_attack(fctxt, pos, ptxt_at_pos, new_ptxt_at_pos)


if __name__ == "__main__":
    main()