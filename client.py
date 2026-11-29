import datetime
import json
import math
import os
import secrets
import socket
import sys


def bytes_to_int(data):
    return int.from_bytes(data, "big")


def int_to_bytes(number, length):
    return number.to_bytes(length, "big")


def to_hex(data):
    return data.hex().upper()


def short(hex_text, keep=16):
    """Shortens a long hex value so the output stays readable."""
    hex_text = hex_text.upper()
    if len(hex_text) <= 2 * keep + 3:
        return hex_text
    return f"{hex_text[:keep]}...{hex_text[-keep:]} ({len(hex_text) * 4} bits)"


def int_hex(number):
    """Hex of a big integer (used to print and store keys)."""
    return format(number, "X")


def constant_time_equal(a, b):
    """Compares two byte strings without stopping at the first difference."""
    if len(a) != len(b):
        return False
    difference = 0
    for x, y in zip(a, b):
        difference |= x ^ y
    return difference == 0


def canonical_json(data):
    """The exact bytes that get signed: keys sorted, no spaces."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


# Modular exponentiation (square-and-multiply), used by RSA and Diffie-Hellman

def mod_pow(base, exponent, modulus):
    """Computes (base ^ exponent) mod modulus without huge numbers."""
    result = 1
    base = base % modulus
    while exponent > 0:
        if exponent & 1:                        # current bit is 1: multiply
            result = (result * base) % modulus
        base = (base * base) % modulus          # square for the next bit
        exponent >>= 1
    return result


# SHA-256 (FIPS 180-4)

def _integer_cube_root(n):
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            return x
        x = y


def _first_primes(count):
    primes, candidate = [], 2
    while len(primes) < count:
        if all(candidate % p for p in primes):
            primes.append(candidate)
        candidate += 1
    return primes


# Constants = first 32 bits of the fractional parts of the square roots (H0)
# and cube roots (K) of the first primes, exactly as FIPS 180-4 defines them
SHA256_H0 = [math.isqrt(p << 64) & 0xFFFFFFFF for p in _first_primes(8)]
SHA256_K = [_integer_cube_root(p << 96) & 0xFFFFFFFF for p in _first_primes(64)]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256(message):
    # Padding: 1 bit, zeros, then the 64-bit message length
    bit_length = len(message) * 8
    message = message + b"\x80"
    message += b"\x00" * ((56 - len(message) % 64) % 64)
    message += bit_length.to_bytes(8, "big")

    h = list(SHA256_H0)
    for start in range(0, len(message), 64):
        chunk = message[start:start + 64]
        w = [int.from_bytes(chunk[i:i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch = (e & f) ^ (~e & g)
            temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) & 0xFFFFFFFF
            S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF
            hh, g, f, e = g, f, e, (d + temp1) & 0xFFFFFFFF
            d, c, b, a = c, b, a, (temp1 + temp2) & 0xFFFFFFFF

        h = [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(x.to_bytes(4, "big") for x in h)


# RSA digital signatures (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017)
# Sign:   S = EM ^ d mod n      Verify: EM = S ^ e mod n
# EM = 00 01 FF ... FF 00 || DigestInfo(SHA-256) || H(m)

SHA256_DIGEST_INFO = bytes.fromhex("3031300D060960864801650304020105000420")


def encode_hash_for_signature(message_hash, k):
    t = SHA256_DIGEST_INFO + message_hash
    return b"\x00\x01" + b"\xFF" * (k - len(t) - 3) + b"\x00" + t


def rsa_sign(message, private_key, who):
    n, d = private_key["n"], private_key["d"]
    k = (n.bit_length() + 7) // 8
    message_hash = sha256(message)
    em = encode_hash_for_signature(message_hash, k)
    signature = mod_pow(bytes_to_int(em), d, n)       # S = EM ^ d mod n
    signature = int_to_bytes(signature, k)
    print(f"\n  --- RSA signature by {who} (private key) ---")
    print(f"  {'H(m) = SHA-256(data)':<26}: {to_hex(message_hash)}")
    print(f"  {'Padded hash EM':<26}: {short(to_hex(em))}")
    print(f"  {'S = EM^d mod n':<26}: {short(to_hex(signature))}")
    return signature


def rsa_verify(message, signature, public_key, who):
    n, e = public_key["n"], public_key["e"]
    k = (n.bit_length() + 7) // 8
    print(f"\n  --- RSA signature check: {who} (public key) ---")
    if len(signature) != k or bytes_to_int(signature) >= n:
        print("  Signature has the wrong size -> INVALID")
        return False
    recovered = int_to_bytes(mod_pow(bytes_to_int(signature), e, n), k)   # EM = S^e mod n
    message_hash = sha256(message)
    expected = encode_hash_for_signature(message_hash, k)
    valid = constant_time_equal(recovered, expected)
    print(f"  {'Recomputed H(m)':<26}: {to_hex(message_hash)}")
    print(f"  {'Hash inside S^e mod n':<26}: {to_hex(recovered[-32:])}")
    print(f"  {'Result':<26}: {'VALID' if valid else 'INVALID'}")
    return valid


def certificate_body(certificate):
    """Everything in the certificate except the CA's signature (this is what the CA signs)."""
    return canonical_json({key: value for key, value in certificate.items() if key != "signature"})


def public_key_from_certificate(certificate):
    return {"n": int(certificate["public_key"]["n"], 16), "e": certificate["public_key"]["e"]}


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_private_key(path):
    data = load_json(path)
    return {"n": int(data["n"], 16), "e": data["e"], "d": int(data["d"], 16)}

# HMAC-SHA256 and HKDF (RFC 2104 / RFC 5869): turn the DH secret into an AES key

def hmac_sha256(key, message):
    if len(key) > 64:
        key = sha256(key)
    key = key.ljust(64, b"\x00")
    inner = bytes(b ^ 0x36 for b in key)
    outer = bytes(b ^ 0x5C for b in key)
    return sha256(outer + sha256(inner + message))


def hkdf_sha256(input_key, salt, info, length=32):
    prk = hmac_sha256(salt, input_key)                     # Extract
    output, block, counter = b"", b"", 1
    while len(output) < length:                            # Expand
        block = hmac_sha256(prk, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


# AES-256 (FIPS 197): 32-byte key, 16-byte blocks, 14 rounds
# The state is 16 bytes stored column by column: state[row + 4 * column]

def gf256_mul(a, b):
    """Multiplication in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return result


def build_sbox():
    """S-box = multiplicative inverse in GF(2^8), then the AES affine transformation."""
    sbox = []
    for x in range(256):
        inverse = 0
        if x != 0:
            inverse = next(y for y in range(1, 256) if gf256_mul(x, y) == 1)
        value = inverse
        for shift in range(1, 5):
            value ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        sbox.append(value ^ 0x63)
    return sbox


SBOX = build_sbox()


def aes256_key_expansion(key):
    """Expands the 32-byte key into 15 round keys of 16 bytes (60 words)."""
    words = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]                      # RotWord
            temp = [SBOX[b] for b in temp]                  # SubWord
            temp[0] ^= rcon                                 # Rcon
            rcon = gf256_mul(rcon, 2)
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]                  # extra SubWord in AES-256
        words.append([words[i - 8][j] ^ temp[j] for j in range(4)])
    return [bytes(words[4 * r] + words[4 * r + 1] + words[4 * r + 2] + words[4 * r + 3])
            for r in range(15)]


def sub_bytes(state):
    return [SBOX[b] for b in state]


def shift_rows(state):
    # Row r moves r places to the left
    return [state[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]


def mix_columns(state):
    out = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c:4 * c + 4]
        out += [gf256_mul(a0, 2) ^ gf256_mul(a1, 3) ^ a2 ^ a3,
                a0 ^ gf256_mul(a1, 2) ^ gf256_mul(a2, 3) ^ a3,
                a0 ^ a1 ^ gf256_mul(a2, 2) ^ gf256_mul(a3, 3),
                gf256_mul(a0, 3) ^ a1 ^ a2 ^ gf256_mul(a3, 2)]
    return out


def add_round_key(state, round_key):
    return [s ^ k for s, k in zip(state, round_key)]


def state_hex(state):
    return bytes(state).hex().upper()


def aes256_encrypt_block(block, round_keys, show_rounds=False):
    """Encrypts one 16-byte block. show_rounds=True prints every round."""
    state = add_round_key(list(block), round_keys[0])
    if show_rounds:
        print(f"\n    --- AES-256 rounds for input block {to_hex(block)} ---")
        print(f"    {'Round  0 AddRoundKey':<24}: {state_hex(state)}")
    for rnd in range(1, 15):
        state = sub_bytes(state)
        if show_rounds and rnd == 1:
            print(f"    {'Round  1 SubBytes':<24}: {state_hex(state)}")
        state = shift_rows(state)
        if show_rounds and rnd == 1:
            print(f"    {'Round  1 ShiftRows':<24}: {state_hex(state)}")
        if rnd != 14:                                       # last round has no MixColumns
            state = mix_columns(state)
            if show_rounds and rnd == 1:
                print(f"    {'Round  1 MixColumns':<24}: {state_hex(state)}")
        state = add_round_key(state, round_keys[rnd])
        if show_rounds:
            print(f"    {f'Round {rnd:2} output':<24}: {state_hex(state)}")
    return bytes(state)


# ---------------------------------------------------------------------------
# GCM mode (NIST SP 800-38D): counter-mode encryption + GHASH authentication tag
# ---------------------------------------------------------------------------

def gf128_mul(x, y):
    """Multiplication in GF(2^128) as GCM defines it (bit 0 = leftmost bit)."""
    R = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


def ghash(h, aad, ciphertext):
    def pad16(data):
        return data + b"\x00" * ((16 - len(data) % 16) % 16)
    data = (pad16(aad) + pad16(ciphertext)
            + (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big"))
    y = 0
    for i in range(0, len(data), 16):
        y = gf128_mul(y ^ bytes_to_int(data[i:i + 16]), h)
    return int_to_bytes(y, 16)


def inc32(counter_block):
    """Adds 1 to the last 4 bytes of the counter block."""
    low = (bytes_to_int(counter_block[12:]) + 1) % (1 << 32)
    return counter_block[:12] + low.to_bytes(4, "big")


def gcm_counter_mode(round_keys, j0, data, show_rounds, label_in, label_out, detail_bytes):
    """CTR part of GCM. Prints the blocks that hold the transaction; the signature blocks are summarised."""
    counter = inc32(j0)
    output = b""
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        keystream = aes256_encrypt_block(counter, round_keys, show_rounds and i == 0)
        result = bytes(a ^ b for a, b in zip(chunk, keystream))
        if i < detail_bytes:
            print(f"  Block {i // 16 + 1}: counter {to_hex(counter)}")
            print(f"    {label_in:<12}: {to_hex(chunk)}")
            print(f"    {'Keystream':<12}: {to_hex(keystream[:len(chunk)])}")
            print(f"    {label_out:<12}: {to_hex(result)}")
        output += result
        counter = inc32(counter)
    if len(data) > detail_bytes:
        first = (detail_bytes + 15) // 16 + 1
        last = (len(data) + 15) // 16
        print(f"  Blocks {first}-{last}: the rest of the {len(data) - detail_bytes}-byte RSA signature,"
              f" encrypted the same way with the next counters")
    return output


def aes_gcm_encrypt(round_keys, nonce, plaintext, aad, show_rounds=False, detail_bytes=None):
    print("\n================ AES-256-GCM ENCRYPTION ================")
    h = bytes_to_int(aes256_encrypt_block(bytes(16), round_keys))   # H = AES_K(0^128)
    j0 = nonce + b"\x00\x00\x00\x01"                              # J0 = nonce || 1
    print(f"  {'Nonce (96 bits)':<22}: {to_hex(nonce)}")
    print(f"  {'AAD (not encrypted)':<22}: {aad.decode('utf-8', 'replace')}")
    print(f"  {'H = AES(K, 0^128)':<22}: {int_to_bytes(h, 16).hex().upper()}")
    print(f"  {'J0 = nonce || 1':<22}: {to_hex(j0)}")
    if detail_bytes is None:
        detail_bytes = len(plaintext)
    ciphertext = gcm_counter_mode(round_keys, j0, plaintext, show_rounds, "Plaintext", "Ciphertext", detail_bytes)
    s = ghash(h, aad, ciphertext)
    tag = bytes(a ^ b for a, b in zip(aes256_encrypt_block(j0, round_keys), s))
    print(f"  {'GHASH(H, AAD, C)':<22}: {to_hex(s)}")
    print(f"  {'Tag = AES(K,J0) XOR S':<22}: {to_hex(tag)}")
    return ciphertext, tag


def aes_gcm_decrypt(round_keys, nonce, ciphertext, tag, aad, show_rounds=False, detail_bytes=None):
    print("\n================ AES-256-GCM DECRYPTION ================")
    h = bytes_to_int(aes256_encrypt_block(bytes(16), round_keys))
    j0 = nonce + b"\x00\x00\x00\x01"
    s = ghash(h, aad, ciphertext)
    expected_tag = bytes(a ^ b for a, b in zip(aes256_encrypt_block(j0, round_keys), s))
    print(f"  {'Nonce (96 bits)':<22}: {to_hex(nonce)}")
    print(f"  {'AAD (not encrypted)':<22}: {aad.decode('utf-8', 'replace')}")
    print(f"  {'Received tag':<22}: {to_hex(tag)}")
    print(f"  {'Recomputed tag':<22}: {to_hex(expected_tag)}")
    # The tag is checked BEFORE anything is decrypted
    if not constant_time_equal(tag, expected_tag):
        print(f"  {'Tag check':<22}: FAILED")
        raise ValueError("Authentication tag mismatch")
    print(f"  {'Tag check':<22}: OK (not modified)")
    if detail_bytes is None:
        detail_bytes = len(ciphertext)
    return gcm_counter_mode(round_keys, j0, ciphertext, show_rounds, "Ciphertext", "Plaintext", detail_bytes)


# ---------------------------------------------------------------------------
# Ephemeral Diffie-Hellman (RFC 3526, 2048-bit MODP group 14)
# Public key = g^x mod p      Shared secret = (peer public)^x mod p
# ---------------------------------------------------------------------------

DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
DH_G = 2
DH_Q = (DH_P - 1) // 2          # p is a safe prime: p = 2q + 1


def dh_hex(value):
    """DH values as 512 hex digits (2048 bits), keeping leading zeros."""
    return format(value, "0512X")


def dh_generate_private_key():
    """A new random 256-bit private key for every session (ephemeral)."""
    return secrets.randbelow(2 ** 256 - 2) + 2


def dh_public_key(private_key):
    return mod_pow(DH_G, private_key, DH_P)


def dh_check_public_key(public_key):
    """Rejects bad values an attacker could send (1, p-1, values outside the group)."""
    return 2 <= public_key <= DH_P - 2 and mod_pow(public_key, DH_Q, DH_P) == 1


def dh_shared_secret(peer_public_key, private_key):
    if not dh_check_public_key(peer_public_key):
        raise ValueError("Invalid Diffie-Hellman public key")
    return mod_pow(peer_public_key, private_key, DH_P)


def derive_session_key(shared_secret, client_nonce, server_nonce):
    secret_bytes = int_to_bytes(shared_secret, 256)
    return hkdf_sha256(secret_bytes, client_nonce + server_nonce,
                       b"Legacy Bank MS3 AES-256-GCM session key", 32)


# Message framing over TCP: 4-byte length, then the JSON message

MAX_MESSAGE_SIZE = 1_000_000


def send_message(connection, message):
    data = json.dumps(message).encode("utf-8")
    connection.sendall(len(data).to_bytes(4, "big") + data)


def receive_exactly(connection, size):
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data


def receive_message(connection):
    size = int.from_bytes(receive_exactly(connection, 4), "big")
    if size > MAX_MESSAGE_SIZE:
        raise ValueError("Message too large")
    return json.loads(receive_exactly(connection, size).decode("utf-8"))

# End of manual cryptography

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000   # 9000 = go through attacker.py (attack tests)
CLIENT_ID = "CLIENT-001"
SERVER_NAME = "Legacy Bank Mainframe"   # the identity the client expects on the certificate
SHOW_AES_ROUNDS = True                  # print the 14 AES rounds for the first block of each message

BASE = os.path.dirname(os.path.abspath(__file__))
PKI = os.path.join(BASE, "pki", "client")

# Client trust store (pre-trusted CA root certificate) and keystore (its own private key)
ca_root_certificate = load_json(os.path.join(PKI, "ca_root_certificate.json"))
KEY_FILE = sys.argv[2] if len(sys.argv) > 2 else os.path.join(PKI, "client_private_key.json")
client_key = load_private_key(KEY_FILE)


def verify_server_certificate(certificate):
    """PKI check: the certificate must be signed by the trusted CA, valid today, and name the bank server."""
    print("\n=============== SERVER CERTIFICATE CHECK (PKI) ===============")
    print(f"  {'Subject':<26}: {certificate['subject']}")
    print(f"  {'Issuer':<26}: {certificate['issuer']}")
    print(f"  {'Valid':<26}: {certificate['not_before']} to {certificate['not_after']}")
    today = datetime.date.today().isoformat()
    if certificate["issuer"] != ca_root_certificate["subject"]:
        print("  Issuer is not the trusted CA -> REJECTED")
        return False
    if certificate["subject"] != SERVER_NAME:
        print("  Certificate is for a different server -> REJECTED")
        return False
    if not certificate["not_before"] <= today <= certificate["not_after"]:
        print("  Certificate expired or not yet valid -> REJECTED")
        return False
    return rsa_verify(certificate_body(certificate), bytes.fromhex(certificate["signature"]),
                      public_key_from_certificate(ca_root_certificate), "CA root signature on certificate")


def handshake(connection):
    # Step 1: Client Hello with a random nonce
    client_nonce = secrets.token_bytes(32)
    send_message(connection, {"type": "client_hello", "client_id": CLIENT_ID, "client_nonce": to_hex(client_nonce)})
    print(f"[CLIENT] Client Hello sent, nonce {to_hex(client_nonce)}")

    # Step 2: Server Hello = certificate + DH public key B + RSA signature
    hello = receive_message(connection)
    certificate = hello["certificate"]
    server_nonce = bytes.fromhex(hello["server_nonce"])
    B = int(hello["server_dh_public"], 16)
    print(f"[CLIENT] Received B = {short(dh_hex(B))}")

    # Step 3: verify the server's identity BEFORE deriving any key
    if not verify_server_certificate(certificate):
        raise ValueError("Untrusted server certificate")
    signed_data = client_nonce + server_nonce + int_to_bytes(B, 256)
    if not rsa_verify(signed_data, bytes.fromhex(hello["signature"]),
                      public_key_from_certificate(certificate), "Server signature on B"):
        raise ValueError("Signature on the DH public key is invalid (possible MITM)")
    print("[CLIENT] Server identity verified")

    # Step 4: new DH key pair for THIS session only (ephemeral)
    print("\n=============== EPHEMERAL DIFFIE-HELLMAN (CLIENT) ===============")
    a = dh_generate_private_key()
    A = dh_public_key(a)
    print(f"  {'Private key a (random)':<26}: {a:064X} (256 bits)")
    print(f"  {'Public key A = g^a mod p':<26}: {short(dh_hex(A))}")
    send_message(connection, {"type": "client_key_exchange", "client_dh_public": dh_hex(A)})

    shared_secret = dh_shared_secret(B, a)               # checks B, then B^a mod p
    session_key = derive_session_key(shared_secret, client_nonce, server_nonce)
    print(f"  {'Shared secret B^a mod p':<26}: {short(dh_hex(shared_secret))}")
    print(f"  {'AES-256 session key':<26}: {to_hex(session_key)}")
    a = None                                             # private key is no longer needed
    return server_nonce, aes256_key_expansion(session_key)


def send_transaction(connection, message, seq, session_id, round_keys):
    # Sign the transaction with the client's private key (signatory identity)
    signed_data = canonical_json({"client_id": CLIENT_ID, "session_id": to_hex(session_id),
                                  "seq": seq, "transaction": message})
    signature = rsa_sign(signed_data, client_key, f"Client '{CLIENT_ID}'")
    transaction_bytes = message.encode("utf-8")
    plaintext = transaction_bytes + signature             # the signature is encrypted too

    # Encrypt transaction + signature with AES-256-GCM (fresh nonce for every message)
    nonce = secrets.token_bytes(12)
    aad = f"{CLIENT_ID}|seq={seq}".encode("utf-8")      # sent in clear but protected by the tag
    ciphertext, tag = aes_gcm_encrypt(round_keys, nonce, plaintext, aad, SHOW_AES_ROUNDS,
                                      detail_bytes=len(transaction_bytes))

    print(f"\nPlain text:  {message}")
    print(f"Cipher text: {to_hex(ciphertext[:len(transaction_bytes)])}  (+ {len(signature)} encrypted signature bytes)")
    print(f"Tag:         {to_hex(tag)}")
    send_message(connection, {"type": "transaction", "client_id": CLIENT_ID, "seq": seq,
                              "nonce": to_hex(nonce), "ciphertext": to_hex(ciphertext), "tag": to_hex(tag)})
    result = receive_message(connection)
    print(f"[CLIENT] Mainframe response for transaction #{seq}: {result['status'].upper()}")


client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # Create a TCP socket
client.connect((HOST, PORT))                                 # Connect to the server (the mainframe)
print(f"[CLIENT] Connected to {HOST}:{PORT} as '{CLIENT_ID}' (signing key: {os.path.relpath(KEY_FILE, BASE)})")
round_keys = None
try:
    session_id, round_keys = handshake(client)
    seq = 0
    while True:
        message = input("\nEnter a transaction (or press Enter to finish): ")
        if not message:
            break
        seq += 1
        send_transaction(client, message, seq, session_id, round_keys)
    send_message(client, {"type": "close"})
except (ValueError, ConnectionError) as error:
    print(f"[CLIENT] Connection aborted: {error}")
finally:
    client.close()
    round_keys = None                                        # session key is erased
    print("[CLIENT] Session closed. Ephemeral DH key and session key erased.")