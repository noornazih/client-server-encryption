import socket

# DES implemented manually (no cryptography libraries), following FIPS 46-3.
# Prints every step of every round so the output can be compared with the
# manual DES computation (Appendix A).


# DES tables (FIPS 46-3)

# Initial Permutation (IP)
IP = [58, 50, 42, 34, 26, 18, 10, 2,
      60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6,
      64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1,
      59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5,
      63, 55, 47, 39, 31, 23, 15, 7]

# Final Permutation (IP^-1), the inverse of IP
IP_INV = [40, 8, 48, 16, 56, 24, 64, 32,
          39, 7, 47, 15, 55, 23, 63, 31,
          38, 6, 46, 14, 54, 22, 62, 30,
          37, 5, 45, 13, 53, 21, 61, 29,
          36, 4, 44, 12, 52, 20, 60, 28,
          35, 3, 43, 11, 51, 19, 59, 27,
          34, 2, 42, 10, 50, 18, 58, 26,
          33, 1, 41, 9, 49, 17, 57, 25]

# Permuted Choice 1 (64 -> 56 bits, drops the 8 parity bits)
PC1 = [57, 49, 41, 33, 25, 17, 9,
       1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27,
       19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15,
       7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29,
       21, 13, 5, 28, 20, 12, 4]

# Permuted Choice 2 (56 -> 48 bits, makes each round subkey)
PC2 = [14, 17, 11, 24, 1, 5,
       3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8,
       16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55,
       30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53,
       46, 42, 50, 36, 29, 32]

# Number of left shifts for C and D in each of the 16 rounds
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# Expansion (32 -> 48 bits)
E = [32, 1, 2, 3, 4, 5,
     4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13,
     12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21,
     20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29,
     28, 29, 30, 31, 32, 1]

# Permutation P (32 -> 32 bits, applied after the S-boxes)
P = [16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9,
     19, 13, 30, 6, 22, 11, 4, 25]

# The 8 S-boxes: each has 4 rows (0-3) and 16 columns (0-15)
S_BOXES = [
    # S1
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    # S2
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    # S3
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    # S4
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    # S5
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    # S6
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    # S7
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    # S8
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


# Helper functions (bits are kept as strings of '0' and '1' so they can be
# printed and compared with the handwritten working)

def bytes_to_bits(data):
    """Turn bytes into a string of bits, 8 bits per byte."""
    return "".join(format(byte, "08b") for byte in data)


def bits_to_bytes(bits):
    """Turn a string of bits back into bytes."""
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def bits_to_hex(bits):
    """Show a bit string as uppercase hex (4 bits per hex digit)."""
    return format(int(bits, 2), "0" + str(len(bits) // 4) + "X")


def group(bits, size):
    """Put a space every `size` bits so the output is easy to read."""
    return " ".join(bits[i:i + size] for i in range(0, len(bits), size))


def permute(bits, table):
    """Output bit n = input bit table[n] (tables count from 1)."""
    return "".join(bits[position - 1] for position in table)


def xor(a, b):
    """XOR two bit strings: 1 if the bits differ, 0 if they are the same."""
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def left_shift(bits, n):
    """Rotate left by n: the bits that fall off the front go to the end."""
    return bits[n:] + bits[:n]


def printable(data):
    """Show bytes as text, with non-printable bytes (like padding) as hex."""
    return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02X}" for b in data)


# Key schedule: 64-bit key -> 16 subkeys of 48 bits
def generate_subkeys(key):
    if len(key) != 8:
        raise ValueError("Incorrect DES key length")

    key_bits = bytes_to_bits(key)
    print("\n================ DES KEY SCHEDULE ================")
    print(f"Key (text)        : {printable(key)}")
    print(f"Key (hex)         : {bits_to_hex(key_bits)}")
    print(f"Key (binary)      : {group(key_bits, 8)}")

    # PC-1: 64 -> 56 bits, then split into C0 and D0 (28 bits each)
    pc1_bits = permute(key_bits, PC1)
    c, d = pc1_bits[:28], pc1_bits[28:]
    print(f"PC-1 (56 bits)    : {group(pc1_bits, 7)}")
    print(f"C0                : {group(c, 7)}")
    print(f"D0                : {group(d, 7)}")

    subkeys = []
    for round_number in range(16):
        # Shift C and D left by 1 or 2, then PC-2 picks 48 of the 56 bits
        c = left_shift(c, SHIFTS[round_number])
        d = left_shift(d, SHIFTS[round_number])
        subkey = permute(c + d, PC2)
        subkeys.append(subkey)
        print(f"Round {round_number + 1:>2}: shift {SHIFTS[round_number]}  "
              f"C{round_number + 1} = {group(c, 7)}  "
              f"D{round_number + 1} = {group(d, 7)}")
        print(f"          K{round_number + 1:<2} = {group(subkey, 6)}  "
              f"(hex {bits_to_hex(subkey)})")
    return subkeys


# Round function f(R, K)
def f_function(right, subkey, round_number, subkey_number):
    # Step 4: Expansion E, 32 -> 48 bits
    expanded = permute(right, E)
    print(f"  E(R{round_number - 1})".ljust(26) + f"= {group(expanded, 6)}")

    # Step 5: XOR with the round subkey (the only place the key is used)
    mixed = xor(expanded, subkey)
    print(f"  K{subkey_number}".ljust(26) + f"= {group(subkey, 6)}")
    print(f"  E(R{round_number - 1}) XOR K{subkey_number}".ljust(26) + f"= {group(mixed, 6)}")

    # Step 6: S-boxes, 8 x (6 bits -> 4 bits) = 32 bits
    sbox_output = ""
    print("  S-box lookups (row = outer bits, column = middle 4 bits):")
    for box in range(8):
        six_bits = mixed[box * 6:(box + 1) * 6]
        row = int(six_bits[0] + six_bits[5], 2)
        column = int(six_bits[1:5], 2)
        value = S_BOXES[box][row][column]
        four_bits = format(value, "04b")
        sbox_output += four_bits
        print(f"    S{box + 1}: input {six_bits}  row {six_bits[0]}{six_bits[5]} = {row}  "
              f"column {six_bits[1:5]} = {column:>2}  value {value:>2}  output {four_bits}")
    print("  S-box output".ljust(26) + f"= {group(sbox_output, 4)}")

    # Step 7: Permutation P
    result = permute(sbox_output, P)
    print("  f = P(S-box output)".ljust(26) + f"= {group(result, 4)}  (hex {bits_to_hex(result)})")
    return result

# One complete DES round (Feistel structure)
def des_round(left, right, subkey, round_number, subkey_number):
    """One complete round: L(i) = R(i-1) and R(i) = L(i-1) XOR f(R(i-1), K(i))."""
    print(f"\n--- Round {round_number} (uses K{subkey_number}) ---")
    f_result = f_function(right, subkey, round_number, subkey_number)   # Steps 4-7
    new_left = right                                                     # Step 8: L(i) = R(i-1)
    new_right = xor(left, f_result)                                      # Step 8: R(i) = L(i-1) XOR f
    print(f"  L{round_number} = R{round_number - 1}".ljust(26)
          + f"= {group(new_left, 4)}  (hex {bits_to_hex(new_left)})")
    print(f"  R{round_number} = L{round_number - 1} XOR f".ljust(26)
          + f"= {group(new_right, 4)}  (hex {bits_to_hex(new_right)})")
    return new_left, new_right

# One 64-bit block through all 16 rounds
def des_block(block, subkeys, decrypting=False):
    bits = bytes_to_bits(block)
    print(f"Input block (binary)  : {group(bits, 8)}")

    # Step 2: Initial Permutation, then split into L0 and R0
    bits = permute(bits, IP)
    left, right = bits[:32], bits[32:]
    print(f"After IP              : {group(bits, 8)}")
    print(f"L0                    : {group(left, 4)}  (hex {bits_to_hex(left)})")
    print(f"R0                    : {group(right, 4)}  (hex {bits_to_hex(right)})")

    # 16 Feistel rounds, each one done by des_round()
    for i in range(16):
        round_number = i + 1
        # Decryption uses the same rounds with the subkeys in reverse order
        subkey_number = 16 - i if decrypting else round_number
        left, right = des_round(left, right, subkeys[subkey_number - 1], round_number, subkey_number)

    # Final swap (R16 L16), then the Final Permutation IP^-1
    swapped = right + left
    output = permute(swapped, IP_INV)
    print(f"\nSwap halves (R16 L16) : {group(swapped, 8)}")
    print(f"After IP^-1           : {group(output, 8)}")
    print(f"Output block (hex)    : {bits_to_hex(output)}")
    return bits_to_bytes(output)


# ECB mode: every 8-byte block is processed independently with the same key
class _DESCipher:
    def __init__(self, key, mode):
        if mode != DES.MODE_ECB:
            raise ValueError("Only ECB mode is implemented")
        self.subkeys = generate_subkeys(key)

    def _process(self, data, decrypting):
        if len(data) % 8 != 0:
            raise ValueError("Data must be a multiple of 8 bytes (64-bit blocks)")
        title = "DECRYPTION" if decrypting else "ENCRYPTION"
        result = b""
        total = len(data) // 8
        for i in range(0, len(data), 8):
            block = data[i:i + 8]
            print(f"\n================ DES {title} - Block {i // 8 + 1} of {total} ================")
            print(f"Input block (text)    : {printable(block)}")
            print(f"Input block (hex)     : {block.hex().upper()}")
            result += des_block(block, self.subkeys, decrypting)
        print(f"\n================ END OF DES {title} ================\n")
        return result

    def encrypt(self, plaintext):
        return self._process(plaintext, decrypting=False)

    def decrypt(self, ciphertext):
        return self._process(ciphertext, decrypting=True)


class DES:
    MODE_ECB = 1

    @staticmethod
    def new(key, mode):
        return _DESCipher(key, mode)


# PKCS#7 padding (block size 8 bytes for DES)
def unpad(data, block_size):
    # Read the last byte to know how many padding bytes to remove, and check them
    if len(data) == 0 or len(data) % block_size != 0:
        raise ValueError("Padding is incorrect.")
    n = data[-1]
    if n < 1 or n > block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("Padding is incorrect.")
    return data[:-n]


# End of manual DES

HOST = "127.0.0.1"
PORT = 8000 
DES_key = b"BANK2026"   # 8 bytes, 64 bits, 56 bits effective key length


def decrypt(ciphertext):
    cipher = DES.new(DES_key, DES.MODE_ECB)
    return unpad(cipher.decrypt(ciphertext), 8).decode("utf-8") # Remove padding and decode to string


def receive_all(connection): # Receive all data from the connection until the client closes it
    data = b"" 
    while True:
        chunk = connection.recv(1024) 
        if not chunk: # If no more data is received, break the loop
            break
        data += chunk
    return data


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # Create a TCP socket
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) # Allow the socket to be reused immediately after the program exits
server.bind((HOST, PORT))
server.listen(1)
print(f"[SERVER] Mainframe listening on {HOST}:{PORT} ...")

while True:
    connection, address = server.accept()
    print(f"\n[SERVER] Connection from {address[0]}:{address[1]}")

    ciphertext = receive_all(connection)
    connection.close()

    print(f"Cipher text: {ciphertext.hex().upper()}")
    # One line per 8-byte block, so identical blocks are easy to spot (Appendix B)
    for i in range(0, len(ciphertext), 8):
        print(f"  Block {i // 8 + 1}: {ciphertext[i:i + 8].hex().upper()}") # Print each 8-byte block in hex format

    try:
        print(f"Plain text: {decrypt(ciphertext)}")
    except ValueError:
        print("Message is corrupted! (wrong key or bad padding)")