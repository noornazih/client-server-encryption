# ca.py - Certificate Authority / PKI setup 
import datetime
import json
import math
import os
import secrets

# Utility functions for cryptography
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

# RSA key generation
# n = p x q,  phi(n) = (p - 1)(q - 1),  e = 65537,  d = e^-1 mod phi(n)

SMALL_PRIMES = _first_primes(300)


def is_probable_prime(n, rounds=40):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:                      # quick trial division first
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:                           # n - 1 = d x 2^r
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False                        # definitely not prime
    return True


def generate_prime(bits):
    while True:
        # Top two bits set so p x q has the full size; last bit set so it is odd
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def modular_inverse(e, phi):
    """Extended Euclidean algorithm: finds d with (e x d) mod phi = 1."""
    old_r, r = e, phi
    old_s, s = 1, 0
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("e has no inverse mod phi(n)")
    return old_s % phi


def generate_rsa_keys(owner, bits=2048, e=65537):
    print(f"\n=============== RSA KEY GENERATION: {owner} ===============")
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue
        n = p * q
        if n.bit_length() == bits:
            break
    d = modular_inverse(e, phi)
    print(f"  {'p (prime)':<26}: {short(int_hex(p))}")
    print(f"  {'q (prime)':<26}: {short(int_hex(q))}")
    print(f"  {'n = p x q':<26}: {short(int_hex(n))}")
    print(f"  {'phi(n) = (p-1)(q-1)':<26}: {short(int_hex(phi))}")
    print(f"  {'e':<26}: {e}")
    print(f"  {'d = e^-1 mod phi(n)':<26}: {short(int_hex(d))}")
    print(f"  {'Check (e x d) mod phi(n)':<26}: {(e * d) % phi}")
    return {"n": n, "e": e, "d": d}

# End of manual cryptography


BASE = os.path.dirname(os.path.abspath(__file__))
PKI = os.path.join(BASE, "pki")
CA_NAME = "Legacy Bank Root CA"
SERVER_NAME = "Legacy Bank Mainframe"
CLIENT_ID = "CLIENT-001"


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
    print(f"  Saved: {os.path.relpath(path, BASE)}")


def private_key_file(key, owner):
    return {"owner": owner, "n": int_hex(key["n"]), "e": key["e"], "d": int_hex(key["d"])}


def make_certificate(subject, subject_key, issuer, issuer_key, days):
    today = datetime.date.today()
    certificate = {
        "version": "LB-CERT-1",
        "serial": secrets.token_hex(8).upper(),
        "subject": subject,
        "issuer": issuer,
        "not_before": today.isoformat(),
        "not_after": (today + datetime.timedelta(days=days)).isoformat(),
        "key_usage": "digitalSignature",
        "public_key": {"algorithm": "RSA-2048", "n": int_hex(subject_key["n"]), "e": subject_key["e"]},
    }
    print(f"\n  Certificate for '{subject}', signed by '{issuer}':")
    signature = rsa_sign(certificate_body(certificate), issuer_key, issuer)
    certificate["signature"] = to_hex(signature)
    return certificate


# 1. Certificate Authority
ca_key = generate_rsa_keys(CA_NAME)
ca_certificate = make_certificate(CA_NAME, ca_key, CA_NAME, ca_key, days=5 * 365)   # self-signed root

# 2. Server (mainframe)
server_key = generate_rsa_keys(SERVER_NAME)
server_certificate = make_certificate(SERVER_NAME, server_key, CA_NAME, ca_key, days=365)

# 3. Client (mobile app)
client_key = generate_rsa_keys(CLIENT_ID)
server_truststore = {
    CLIENT_ID: {"owner": "Legacy Bank mobile app", "n": int_hex(client_key["n"]), "e": client_key["e"]}
}

print("\n================ SAVING PKI FILES ================")
save_json(os.path.join(PKI, "ca", "ca_private_key.json"), private_key_file(ca_key, CA_NAME))
# Client side: trust store (CA root certificate) and keystore (its own private key)
save_json(os.path.join(PKI, "client", "ca_root_certificate.json"), ca_certificate)
save_json(os.path.join(PKI, "client", "client_private_key.json"), private_key_file(client_key, CLIENT_ID))
# Server side: keystore (its private key + certificate) and truststore (client public keys)
save_json(os.path.join(PKI, "server", "server_private_key.json"), private_key_file(server_key, SERVER_NAME))
save_json(os.path.join(PKI, "server", "server_certificate.json"), server_certificate)
save_json(os.path.join(PKI, "server", "truststore.json"), server_truststore)
print("\n[CA] PKI setup complete. Start server.py, then client.py.")