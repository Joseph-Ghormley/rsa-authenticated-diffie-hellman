#!/usr/bin/env python3
"""
Part 4.1: RSA key generation, sign (private op), verify (public op).

Usage:
    time python3 rsa.py <STUDENT_ID> --name alice
    time python3 rsa.py <STUDENT_ID> --name bob      # Bob's keys for part 4.3 (new primes)

Keys are saved to keys_<name>.json so part 4.3 can reuse them.
"""
import argparse
import json
import math
import secrets
import time


# ---------- Step 1: primality test (Miller-Rabin, implemented here; no library prime function) ----------
def is_probable_prime(n, rounds=40):
    """Return True if n is (almost certainly) prime."""
    if n < 2:
        return False
    # Quick trial division by small primes
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    # Write n - 1 = d * 2^s with d odd
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    # Each round picks a random base a; a composite n fails with prob >= 3/4 per round
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2          # a in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False                          # a is a witness: n is composite
    return True


def next_prime(start):
    """Smallest prime >= start (checks odd numbers only)."""
    candidate = start | 1
    tested = 0
    while not is_probable_prime(candidate):
        candidate += 2
        tested += 1
    return candidate, tested


def random_prime(digits, floor):
    """A prime with about `digits` digits, strictly greater than `floor`."""
    low = max(10 ** (digits - 1), floor + 1)
    start = low + secrets.randbelow(10 ** digits - low)
    return next_prime(start)


# ---------- Step 2: modular inverse via extended Euclidean algorithm ----------
def extended_gcd(a, b):
    """Return (g, x) with g = gcd(a, b) and a*x ≡ g (mod b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
    return old_r, old_x


def mod_inverse(e, phi):
    g, x = extended_gcd(e, phi)
    if g != 1:
        raise ValueError("e has no inverse mod phi(n)")
    return x % phi


# ---------- Helpers ----------
def id_to_int(student_id):
    """ASCII bytes of the ID -> hex -> integer (e.g. 'XY12345' -> 0x58593132333435)."""
    hex_str = student_id.encode("ascii").hex()
    return hex_str, int(hex_str, 16)


def timed(label, fn, *args):
    t0 = time.perf_counter()
    result = fn(*args)
    print(f"   [{label}: {time.perf_counter() - t0:.4f} s]")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("student_id", help="ID string to sign, e.g. XY12345")
    parser.add_argument("--name", default="alice", help="Key owner (alice or bob)")
    parser.add_argument("--digits", type=int, default=40,
                        help="Digits per prime (40 -> n has ~80 digits, enough for part 4.3)")
    args = parser.parse_args()

    id_digits = "".join(ch for ch in args.student_id if ch.isdigit())
    last4 = int(id_digits[-4:])
    print(f"=== RSA key generation for {args.name} ===")
    print(f"Student ID: {args.student_id}   last 4 digits: {last4}\n")

    # i. Choose primes p and q, each > last 4 digits of ID
    print("i. Finding primes p and q")
    p, tried_p = timed("p", random_prime, args.digits, last4)
    q, tried_q = timed("q", random_prime, args.digits, last4)
    while q == p:
        q, tried_q = random_prime(args.digits, last4)
    print(f"   p = {p}   ({len(str(p))} digits, {tried_p} odd candidates rejected)")
    print(f"   q = {q}   ({len(str(q))} digits, {tried_q} odd candidates rejected)")
    print(f"   p > {last4}: {p > last4}    q > {last4}: {q > last4}\n")

    # ii. n and phi(n)
    print("ii. Computing n and phi(n)")
    n = p * q
    phi = (p - 1) * (q - 1)
    print(f"   n = p * q = {n}   ({len(str(n))} digits)")
    print(f"   phi(n) = (p-1)(q-1) = {phi}\n")

    # iii. Public key: pick e with 1 < e < phi and gcd(e, phi) = 1
    print("iii. Choosing public exponent e")
    e = 65537
    while math.gcd(e, phi) != 1:
        e += 2
    print(f"   e = {e}   gcd(e, phi(n)) = {math.gcd(e, phi)}")
    print(f"   Public key PU = (e, n) = ({e}, {n})\n")

    # iv. Private key: d = e^-1 mod phi(n)
    print("iv. Computing private exponent d")
    d = timed("d", mod_inverse, e, phi)
    print(f"   d = {d}")
    print(f"   check (e * d) mod phi(n) = {(e * d) % phi}")
    print(f"   Private key PR = (d, n) = ({d}, {n})\n")

    # v. Message M = Student ID as ASCII hex, read as an integer
    print("v. Encoding message M")
    hex_str, M = id_to_int(args.student_id)
    print(f"   M = 0x{hex_str} = {M}")
    if M >= n:
        raise SystemExit("   ERROR: M >= n. Use bigger primes (--digits).")
    print(f"   M < n: True\n")

    # vi. Private-key operation: C = M^d mod n
    print("vi. Private-key operation C = M^d mod n")
    C = timed("sign", pow, M, d, n)
    print(f"   C = {C}\n")

    # vii. Public-key operation: M' = C^e mod n, check M' == M
    print("vii. Public-key operation M' = C^e mod n")
    M2 = timed("verify", pow, C, e, n)
    print(f"   M' = {M2}")
    print(f"   M' == M: {M2 == M}\n")

    out = f"keys_{args.name}.json"
    with open(out, "w") as f:
        json.dump({"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d}, f, indent=2)
    print(f"Keys saved to {out}")


if __name__ == "__main__":
    main()
