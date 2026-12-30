# Technical write-up

This covers how each program works, what the timings show, and where the design falls short. For the overview and setup, see the [README](../README.md).

## Notation

| Symbol | Meaning |
|---|---|
| `p`, `q` | In RSA, the two secret primes. In Diffie-Hellman, `q` alone is the public prime modulus. |
| `n`, `e`, `d` | RSA modulus, public exponent, private exponent |
| `g` | Diffie-Hellman generator, a primitive root modulo `q` |
| `X_A`, `X_B` | Private values of Alice and Bob |
| `Y_A`, `Y_B` | Public values, `g^X mod q` |
| `S_A`, `S_B` | Signatures by Alice and Bob |
| `S_AB`, `S'_AB` | The shared key as computed by Bob and by Alice |

The screenshots and some program output refer to parts 4.1, 4.2 and 4.3. Those are `rsa.py`, `dh.py` and `auth_dh.py`.

## RSA (`src/rsa.py`)

### Finding primes

The program picks a random starting point with `secrets`, then tests odd numbers upward until one is prime. Each test has two stages:

1. **Trial division** by the 12 primes up to 37, which removes most composites cheaply.
2. **Miller-Rabin**, 40 rounds. A composite survives one round with probability at most 1/4, so it survives all 40 with probability at most 4^-40.

About one odd number in 46 is prime near 40 digits. The four RSA searches rejected 3, 80, 8 and 69 candidates, an average of 40, which fits.

### Building the key pair

- `n = p * q` and `phi = (p - 1)(q - 1)`.
- `e = 65537`, moving to the next odd number if it shares a factor with `phi`.
- `d` is the inverse of `e` modulo `phi`, from the extended Euclidean algorithm. The program prints `(e * d) mod phi`, which should be 1.

### Signing and verifying

The message is an ID string read as one large integer. Signing computes `C = M^d mod n`, and verifying computes `C^e mod n` and checks that it equals `M`.

This is signing, not encryption. **Anyone with the public key can turn `C` back into `M`.** That affected this repo directly: the screenshots print the public key next to `C`, so hiding `M` alone would still have exposed the ID. Both are covered.

## Diffie-Hellman (`src/dh.py`)

### Why a safe prime

To prove `g` is a primitive root modulo `q`, you need the prime factors of `q - 1`. Factoring a large number is hard, so the program chooses `q` so that the answer is already known. It searches for a prime `r` where `q = 2r + 1` is also prime, which makes the only prime factors 2 and `r`.

The primitive-root test is then two modular exponentiations. `g` passes if neither `g^((q-1)/2)` nor `g^((q-1)/r)` equals 1 modulo `q`.

The search tests `r` first. Most candidates fail there, so `q` rarely gets tested.

### The exchange

Alice computes `Y_B^X_A mod q` and Bob computes `Y_A^X_B mod q`. Both equal `g^(X_A * X_B) mod q`, so they match without the key ever being sent.

## Authenticated exchange (`src/auth_dh.py`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/diagrams/auth-dh-flow-dark.svg">
  <img alt="Message flow of the authenticated exchange" src="../assets/diagrams/auth-dh-flow-light.svg">
</picture>

### Why Bob sends `Y_A` back

If Bob signed only `Y_B`, an attacker could record that message and replay it in a later session. The signature would still verify. By signing `Y_A || Y_B`, Bob ties his reply to the value Alice just sent. She checks that her own `Y_A` came back, which shows the reply was made for this exchange.

### Sizing the keys

RSA can only sign a number smaller than `n`. Bob signs two public values joined together, so:

| Exchange prime | Joined value, at most | Primes needed | Default 40-digit primes |
|---|---|---|---|
| 30 digits | 60 digits | 31 digits each or more | Works, `n` has at least 79 digits |
| 51 digits | 102 digits | 52 digits each or more | Fails the size check |

The RSA key size therefore depends on a choice made in a different program. I had to plan for this up front, and it was one of the harder parts of the project. To sign the larger exchange, generate both key pairs with `--digits 52` and run `auth_dh.py --params dh_bonus.json`.

## Where the time goes

### Expected cost

Let `k` be the number of bits in the prime. These estimates use schoolbook multiplication, which costs `O(k^2)`.

| Step | Cost | Reason |
|---|---|---|
| Modular exponentiation | `O(k^3)` | About `k` squarings at `O(k^2)` each |
| One Miller-Rabin round | `O(k^3)` | One exponentiation, plus a few squarings |
| Modular inverse | `O(k^2)` | Extended Euclid |
| Finding one RSA prime | `O(k^4)` | About `k` candidates at `O(k^3)` each |
| **Finding a safe prime** | **`O(k^5)`** | About `k^2` candidates, because `r` and `2r + 1` must both be prime |
| Key exchange | `O(k^3)` | Four exponentiations in total |

The number of rounds is fixed at 40, so it does not change the growth rate. Trial division lowers the cost by a constant factor.

### Measured cost

| | 30-digit prime (100 bits) | 51-digit prime (168 bits) | Ratio |
|---|---|---|---|
| Search time | 0.0145 s | 0.5990 s | 41x |
| Candidates tested | 562 | 10,452 | 18.6x |
| Time per candidate | about 26 µs | about 57 µs | 2.2x |
| Candidates expected | about 1,770 | about 5,100 | 2.9x |

The expected counts come from the standard density estimate for safe primes, roughly `ln(r) * ln(q) / 2.64` odd candidates.

**The 41x figure overstates the real difference.** The smaller search finished in about a third of the expected candidates, and the larger one needed about twice as many. Both are ordinary luck for a random search. With average luck, the measured time per candidate suggests a slowdown nearer 6x (2.9 x 2.2).

One run per size is too little data to confirm a growth rate. A proper benchmark would repeat each size many times and report the median and spread.

## Security review

The code is a teaching model. These are the gaps I would raise in a review.

| Issue | Why it matters | Fix |
|---|---|---|
| Failed checks only print `False` | With an altered `S_B`, the program reports the mismatch, still computes a key and exits normally | Stop before deriving a key |
| `assert` guards the size limits | Python drops assertions when run with `-O` | Raise an exception |
| No hash or padding on signatures | Unpadded RSA lets an attacker pick a random signature and compute the value it "signs", and lets valid signatures be multiplied into new ones | RSA-PSS or Ed25519 |
| Bob's check uses Alice's own variable | In one process, Bob can compare against the true `Y_A`. A real Bob has only `S_A`, so he needs another way to reject a forged value | Padding, or at least a check that `1 < Y_A < q - 1` |
| Identities are not signed | Neither signature names the intended recipient, so a party could be misled about who it shares a key with | Sign both identities, as SIGMA-style protocols do |
| `S_A` can be replayed | Alice's first message contains nothing fresh from Bob | Add a nonce from Bob, or a final confirmation message |
| The shared value is used as the key | It is a number, not uniformly random bits | Pass it through a key derivation function such as HKDF |
| The generator covers the full group | With a primitive root, anyone can tell whether a private value is odd or even | Use a generator of the subgroup of order `r` |
| Sizes are far too small | A modulus of about 265 bits can be factored on ordinary hardware | 2048-bit or larger, or X25519 |
| Python's `pow` is not constant-time | Timing can leak information about private exponents | Use a vetted library |
| Private keys are saved as plain JSON | Anyone with file access can read them | Encrypt them, or keep them in a key store |

Two input problems also remain. An ID with no digits crashes with a `ValueError`, and so does a very small `--digits` value such as 3. Both need validation with a clear message.

## What was hard

- **Key sizes.** I did not see at first that the values being signed would decide how large the RSA keys had to be.
- **Keeping roles straight.** Message, signature, public key and private key are all just large integers, and it is easy to mix them up.
- **Miller-Rabin.** It was new to me, and I had to learn it for this project.
- **Freshness.** Why Bob echoes `Y_A` took me a while to understand. It turned out to be one of the most interesting ideas in the project.

## What I would do next

1. Make every failed check stop the program, and replace each `assert` with an exception.
2. Add tests: known-answer cases, tampered signatures and swapped public values.
3. Split Alice and Bob into separate processes that talk over a socket, so neither can see the other's private values.
4. Benchmark the prime search over many runs and several sizes, then compare the growth with the `O(k^5)` estimate.
