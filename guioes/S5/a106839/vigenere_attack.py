import sys

FREQS = {
    'A': 0.1463, 'E': 0.1257, 'O': 0.1073, 'S': 0.0781, 'R': 0.0653,
    'I': 0.0618, 'N': 0.0505, 'D': 0.0499, 'M': 0.0474, 'U': 0.0463,
    'T': 0.0434, 'C': 0.0388, 'L': 0.0278, 'P': 0.0252, 'V': 0.0167,
    'G': 0.0130, 'H': 0.0128, 'Q': 0.0120, 'B': 0.0104, 'F': 0.0102,
    'Z': 0.0047, 'J': 0.0040, 'X': 0.0021, 'K': 0.0002, 'W': 0.0001,
    'Y': 0.0001
}

def get_freq_score(text):
    """Calculates the average frequency score of the alphabetic characters in the text."""
    score = 0
    total = 0
    for c in text:
        if c.isalpha():
            score += FREQS.get(c.upper(), 0)
            total += 1
    return score / total if total > 0 else 0

def decrypt(text, key):
    """Decrypts a Vigenère cryptogram using the given key, preserving symbols/case."""
    res = []
    key_idx = 0
    k_len = len(key)
    for c in text:
        if c.isalpha():
            shift = ord(key[key_idx % k_len].upper()) - ord('A')
            # Plain = (Cipher - Shift) mod 26
            new_val = (ord(c.upper()) - ord('A') - shift) % 26
            res.append(chr(new_val + ord('A')))
            key_idx += 1
        else:
            res.append(c)
    return "".join(res)

def main():
    if len(sys.argv) < 4:
        return

    try:
        k_size = int(sys.argv[1])
    except ValueError:
        return

    cryptogram = sys.argv[2]
    # Clean version for internal index matching (ignores spaces/symbols)
    clean_crypto = "".join(c.upper() for c in cryptogram if c.isalpha())
    words = [w.upper() for w in sys.argv[3:]]

    # Pre-rank the best shifts for each of the k_size slices based on frequency analysis
    slices_shifts = []
    for i in range(k_size):
        slice_chars = clean_crypto[i::k_size]
        rankings = []
        for s in range(26):
            # Sum of frequencies of chars if this shift was used
            dec_slice = "".join(chr(((ord(c) - ord('A') - s) % 26) + ord('A')) for c in slice_chars)
            score = sum(FREQS.get(c, 0) for c in dec_slice)
            rankings.append((score, chr(s + ord('A'))))
        rankings.sort(key=lambda x: x[0], reverse=True)
        slices_shifts.append([item[1] for item in rankings])

    candidates = []

    # Attempt to find the key by trying each target word at every possible position
    for word in words:
        for p in range(len(clean_crypto) - len(word) + 1):
            temp_key = [None] * k_size
            possible = True
            for i in range(len(word)):
                k_idx = (p + i) % k_size
                # Shift = (Cipher - Plain) mod 26
                char_crypto = ord(clean_crypto[p + i])
                char_plain = ord(word[i])
                shift_val = (char_crypto - char_plain) % 26
                char_key = chr(shift_val + ord('A'))
                
                # Check for key consistency
                if temp_key[k_idx] is not None and temp_key[k_idx] != char_key:
                    possible = False
                    break
                temp_key[k_idx] = char_key
            
            if possible:
                # If the key is partially determined, fill the rest with the most likely frequency shifts
                for k in range(k_size):
                    if temp_key[k] is None:
                        temp_key[k] = slices_shifts[k][0]
                
                final_key = "".join(temp_key)
                plaintext = decrypt(cryptogram, final_key)
                
                # Score the full plaintext to find the most 'Portuguese' candidate
                score = get_freq_score(plaintext)
                candidates.append((score, final_key, plaintext))

    if not candidates:
        return # Resposta vazia

    # Output the best candidate
    candidates.sort(key=lambda x: x[0], reverse=True)
    best_key = candidates[0][1]
    best_plain = candidates[0][2]
    
    print(best_key)
    print(best_plain)

if __name__ == "__main__":
    main()
