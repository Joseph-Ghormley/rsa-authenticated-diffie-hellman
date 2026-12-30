#!/usr/bin/env python3
"""
Part 4.2: Diffie-Hellman key exchange.

Usage:
    time python3 dh.py <STUDENT_ID>
        Part 4.2: 30-digit safe prime, smallest primitive root > last 2 digits of ID.

    time python3 dh.py <STUDENT_ID> --digits 51 --root-floor 99 --out dh_bonus.json
        Bonus: 51-digit safe prime, primitive root of at least 3 digits.

Needs rsa.py in the same folder (reuses its is_probable_prime function).
Values are saved to dh_params.json (or --out) so part 4.3 can reuse X_A, X_B, Y_A, Y_B.
"""
import argparse
import json
import secrets
import time

from rsa import is_probable_prime


# ---------- Step 1: find a safe prime q = 2r + 1 (r also prime) ----------
def find_safe_prime(digits):
    """Return (q, r, tested): q has `digits` digits, q = 2r + 1, both prime."""
    low_q, high_q = 10 ** (digits - 1), 10 ** digits
    r = ((low_q + secrets.randbelow(high_q - low_q)) // 2) | 1   # random odd r
    tested = 0
    while True:
        q = 2 * r + 1
        if q >= high_q:                      # ran past the digit range: start over
            r = (low_q // 2) | 1
            continue
        tested += 1
        # r is tested first: most candidates fail here, so q is rarely tested
        if is_probable_prime(r) and is_probable_prime(q):
            return q, r, tested
        r += 2


# ---------- Step 2: primitive root test ----------
def is_primitive_root(g, q, prime_factors_of_q_minus_1):
    """
    g is a primitive root mod q iff g^((q-1)/f) mod q != 1
    for every prime factor f of q - 1.
    """
    for f in prime_factors_of_q_minus_1:
        if pow(g, (q - 1) // f, q) == 1:
            return False
    return True


def smallest_primitive_root_above(floor, q, factors):
    """Search g = floor+1, floor+2, ... and return the first primitive root."""
    g = floor + 1
    rejected = []
    while not is_primitive_root(g, q, factors):
        rejected.append(g)
        g += 1
    return g, rejected


# ---------- Helpers ----------
def random_private_key(above, q):
    """Random X with above < X < q - 1."""
    return above + 1 + secrets.randbelow(q - 2 - above)


def timed(label, fn, *args):
    t0 = time.perf_counter()
    result = fn(*args)
    print(f"   [{label}: {time.perf_counter() - t0:.4f} s]")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("student_id", help="ID string whose digits set the minimum values, e.g. XY12345")
    parser.add_argument("--digits", type=int, default=30,
                        help="Digits in the prime q (base: at least 30; bonus: more than 50)")
    parser.add_argument("--root-floor", type=int, default=None,
                        help="Primitive root must be greater than this (default: last 2 digits of ID)")
    parser.add_argument("--out", default="dh_params.json", help="File to save values to")
    args = parser.parse_args()

    id_digits = "".join(ch for ch in args.student_id if ch.isdigit())
    last2, last5 = int(id_digits[-2:]), int(id_digits[-5:])
    root_floor = last2 if args.root_floor is None else args.root_floor
    print("=== Diffie-Hellman key exchange ===")
    print(f"Student ID: {args.student_id}   last 2 digits: {last2}   last 5 digits: {last5}\n")

    # i. Prime q with at least `digits` digits (a safe prime, so q - 1 is easy to factor)
    print(f"i. Finding a {args.digits}-digit safe prime q = 2r + 1")
    q, r, tested = timed("safe prime", find_safe_prime, args.digits)
    print(f"   q = {q}   ({len(str(q))} digits, {tested} candidates tested)")
    print(f"   r = (q - 1) / 2 = {r}")
    print(f"   q prime: {is_probable_prime(q)}   r prime: {is_probable_prime(r)}\n")

    # ii. Smallest primitive root g greater than root_floor
    factors = [2, r]                         # q - 1 = 2 * r, so its prime factors are 2 and r
    print(f"ii. Smallest primitive root g > {root_floor}")
    print("   q - 1 = 2 * r, so g is a primitive root iff")
    print("   g^((q-1)/2) mod q != 1  and  g^((q-1)/r) mod q != 1")
    g, rejected = timed("primitive root", smallest_primitive_root_above, root_floor, q, factors)
    print(f"   rejected: {rejected if rejected else 'none'}")
    print(f"   g = {g}")
    print(f"   g^((q-1)/2) mod q = {pow(g, (q - 1) // 2, q)}   (!= 1)")
    print(f"   g^((q-1)/r) mod q = {pow(g, (q - 1) // r, q)}   (!= 1)\n")

    # iii. Private keys X_A, X_B greater than last 5 digits of ID
    print(f"iii. Choosing private keys X_A, X_B > {last5}")
    XA = random_private_key(last5, q)
    XB = random_private_key(last5, q)
    print(f"   X_A = {XA}")
    print(f"   X_B = {XB}\n")

    # iv. Public values
    print("iv. Public values")
    YA = timed("Y_A", pow, g, XA, q)
    YB = timed("Y_B", pow, g, XB, q)
    print(f"   Y_A = g^X_A mod q = {YA}")
    print(f"   Y_B = g^X_B mod q = {YB}\n")

    # v. Shared key computed by each side
    print("v. Shared key")
    S_alice = timed("Alice", pow, YB, XA, q)
    S_bob = timed("Bob", pow, YA, XB, q)
    print(f"   Alice: S_AB = Y_B^X_A mod q = {S_alice}")
    print(f"   Bob:   S_AB = Y_A^X_B mod q = {S_bob}")
    print(f"   Match: {S_alice == S_bob}\n")

    with open(args.out, "w") as f:
        json.dump({"q": q, "g": g, "XA": XA, "XB": XB, "YA": YA, "YB": YB, "S_AB": S_alice},
                  f, indent=2)
    print(f"Values saved to {args.out}")


if __name__ == "__main__":
    main()
