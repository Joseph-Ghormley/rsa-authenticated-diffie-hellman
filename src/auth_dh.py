#!/usr/bin/env python3
"""
Part 4.3: Authenticated Diffie-Hellman key exchange.

Before running:
    time python3 rsa.py <STUDENT_ID> --name bob     # Bob's RSA keys (new primes) -> keys_bob.json

Then:
    time python3 auth_dh.py

Reads keys_alice.json (part 4.1), keys_bob.json, and dh_params.json (part 4.2).
"""
import argparse
import json
import time


def load(path):
    with open(path) as f:
        return json.load(f)


def timed(label, fn, *args):
    t0 = time.perf_counter()
    result = fn(*args)
    print(f"   [{label}: {time.perf_counter() - t0:.4f} s]")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--params", default="dh_params.json", help="DH values from part 4.2")
    args = parser.parse_args()

    alice = load("keys_alice.json")
    bob = load("keys_bob.json")
    dh = load(args.params)
    q, XA, XB, YA, YB = dh["q"], dh["XA"], dh["XB"], dh["YA"], dh["YB"]

    print("=== Authenticated Diffie-Hellman ===\n")

    # i-ii. Keys
    print("i-ii. RSA keys")
    print(f"   Alice PU_A = (e, n) = ({alice['e']}, {alice['n']})")
    print(f"   Alice PR_A = (d, n) = ({alice['d']}, {alice['n']})")
    print(f"   Bob   PU_B = (e, n) = ({bob['e']}, {bob['n']})")
    print(f"   Bob   PR_B = (d, n) = ({bob['d']}, {bob['n']})")
    print(f"   Bob's primes differ from Alice's: "
          f"{len({alice['p'], alice['q'], bob['p'], bob['q']}) == 4}\n")

    # iii. DH values from part 4.2
    print("iii. DH values from part 4.2")
    print(f"   q = {q}")
    print(f"   X_A = {XA}   Y_A = {YA}")
    print(f"   X_B = {XB}   Y_B = {YB}\n")

    # iv. Alice signs Y_A with her private key
    print("iv. Alice signs Y_A: S_A = Y_A^d_A mod n_A")
    assert YA < alice["n"], "Y_A must be smaller than Alice's n"
    SA = timed("sign", pow, YA, alice["d"], alice["n"])
    print(f"   S_A = {SA}\n")

    # v. Bob verifies S_A with Alice's public key, then computes the shared key
    print("v. Bob verifies S_A with PU_A and computes S_AB")
    YA_bob = timed("verify", pow, SA, alice["e"], alice["n"])
    print(f"   Y_A recovered by Bob = S_A^e_A mod n_A = {YA_bob}")
    print(f"   Matches Y_A: {YA_bob == YA}")
    S_AB = timed("shared key", pow, YA_bob, XB, q)
    print(f"   S_AB = Y_A^X_B mod q = {S_AB}\n")

    # vi. Bob signs Y_A || Y_B with his private key
    print("vi. Bob signs Y_A || Y_B: S_B = (Y_A||Y_B)^d_B mod n_B")
    concat = int(str(YA) + str(YB))
    print(f"   Y_A || Y_B = {concat}   ({len(str(concat))} digits)")
    assert concat < bob["n"], "Y_A||Y_B must be smaller than Bob's n"
    SB = timed("sign", pow, concat, bob["d"], bob["n"])
    print(f"   S_B = {SB}\n")

    # vii. Alice verifies S_B with Bob's public key, splits it, checks Y_A, computes S'_AB
    print("vii. Alice verifies S_B with PU_B and computes S'_AB")
    recovered = str(timed("verify", pow, SB, bob["e"], bob["n"]))
    print(f"   Recovered Y_A || Y_B = {recovered}")
    ya_part = recovered[:len(str(YA))]           # Alice knows her own Y_A, so she knows its length
    yb_part = int(recovered[len(str(YA)):])
    print(f"   Extracted Y_A = {ya_part}   matches Alice's Y_A: {int(ya_part) == YA}")
    print(f"   Extracted Y_B = {yb_part}")
    S_AB_alice = timed("shared key", pow, yb_part, XA, q)
    print(f"   S'_AB = Y_B^X_A mod q = {S_AB_alice}\n")

    # viii. Compare
    print("viii. Compare")
    print(f"   S_AB  = {S_AB}")
    print(f"   S'_AB = {S_AB_alice}")
    print(f"   S_AB == S'_AB: {S_AB == S_AB_alice}")


if __name__ == "__main__":
    main()
