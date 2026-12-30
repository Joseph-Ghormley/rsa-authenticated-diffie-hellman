# RSA and Authenticated Diffie-Hellman in Python

Two people who have never met can agree on a secret over a line that anyone can read. This project builds that exchange from its parts, then adds the signatures that stop an attacker from sitting in the middle.

It has three small Python programs and uses only the standard library. The primality test, modular inverse, safe-prime search and primitive-root test are implemented here, not imported.

> **Educational code. Do not use it to protect real data.** The keys are deliberately small and the RSA has no padding. [Known limitations](#known-limitations-and-what-id-improve) explains what a real system needs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/auth-dh-flow-dark.svg">
  <img alt="Message flow: Alice sends a signed public value, Bob returns a signature over both public values, and both compute the same key" src="assets/diagrams/auth-dh-flow-light.svg">
</picture>

## What it demonstrates

- **Cryptography at the algorithm level.** Miller-Rabin primality testing, RSA key generation, and Diffie-Hellman over a safe prime.
- **Protocol reasoning.** Why unauthenticated Diffie-Hellman fails, and why Bob signs Alice's public value along with his own.
- **Sizing across components.** RSA can only sign a number smaller than its modulus, so the key-exchange size sets the minimum RSA key size.
- **Performance analysis.** Where the time goes, and why a single timing run can mislead.
- **Security self-review.** Specific weaknesses in this code and the fix for each.

**Tools:** Python 3 standard library (`secrets`, `argparse`, `json`), Linux, `time`, Make

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/pipeline-dark.svg">
  <img alt="rsa.py makes keys for Alice and Bob, dh.py makes the exchange values, and auth_dh.py combines them" src="assets/diagrams/pipeline-light.svg">
</picture>

| Program | What it does |
|---|---|
| [`src/rsa.py`](src/rsa.py) | Finds two 40-digit primes, builds a key pair, then signs and verifies a message |
| [`src/dh.py`](src/dh.py) | Finds a safe prime and a primitive root, then runs the key exchange from both sides |
| [`src/auth_dh.py`](src/auth_dh.py) | Signs the public values with RSA, verifies them, and compares the two shared keys |

`auth_dh.py` plays both Alice and Bob in one process. It models the protocol and does not send anything over a network.

## Why the signatures matter

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagrams/mitm-dark.svg">
  <img alt="An attacker between Alice and Bob swaps the public values and shares one key with each of them" src="assets/diagrams/mitm-light.svg">
</picture>

In plain Diffie-Hellman, an attacker can swap the public values and end up sharing one key with each side. Signing the values ties them to a known RSA key. Bob also signs Alice's value back to her, so she can tell his reply belongs to this exchange and was not replayed from an old one.

## Results

These are single runs on a Linux lab VM with Python 3.12.3.

| Run | Main search | Candidates | Whole program |
|---|---|---|---|
| RSA keys, Alice (two 40-digit primes) | 0.0018 s + 0.0029 s | 3 and 80 rejected | 0.065 s |
| RSA keys, Bob (two 40-digit primes) | 0.0018 s + 0.0024 s | 8 and 69 rejected | 0.051 s |
| Diffie-Hellman, 30-digit safe prime | 0.0145 s | 562 tested | 0.068 s |
| Diffie-Hellman, 51-digit safe prime | 0.5990 s | 10,452 tested | 0.657 s |
| Authenticated exchange | none | none | 0.039 s |

Finding the safe prime dominates. Each key-exchange step took about 0.0001 s or less at both sizes. The [write-up](docs/WRITEUP.md#where-the-time-goes) works out how much of the 41x slowdown was expected and how much was luck.

### Authenticated exchange

Both sides reach the same key, and every check prints `True`. Gray bars cover login details, private keys and shared secrets.

![Terminal output of the authenticated exchange, ending with matching shared keys](assets/screenshots/authenticated_dh.png)

<details>
<summary><b>RSA key generation (Alice and Bob)</b></summary>

![Terminal output of RSA key generation for Alice](assets/screenshots/rsa_keygen_alice.png)

![Terminal output of RSA key generation for Bob](assets/screenshots/rsa_keygen_bob.png)

</details>

<details>
<summary><b>Diffie-Hellman with 30-digit and 51-digit primes</b></summary>

![Terminal output of the 30-digit Diffie-Hellman exchange](assets/screenshots/dh_exchange_30_digit.png)

![Terminal output of the 51-digit Diffie-Hellman exchange](assets/screenshots/dh_exchange_51_digit.png)

</details>

## Run it

You need Python 3 and nothing else. `XY12345` is a placeholder: any ASCII ID that contains digits works. It becomes the RSA message, and its digits set minimum values for the keys.

**Linux or macOS**

```bash
make            # Alice's keys, Bob's keys, exchange, authenticated exchange
make bonus      # exchange with a 51-digit safe prime
make clean      # delete generated keys and values
```

**Windows PowerShell**

```powershell
mkdir out; cd out
python ..\src\rsa.py XY12345 --name alice
python ..\src\rsa.py XY12345 --name bob
python ..\src\dh.py XY12345
python ..\src\auth_dh.py
```

Every run makes new random values, so your numbers will differ from the screenshots. Generated keys go in `out/`, which Git ignores.

## Known limitations and what I'd improve

1. **A failed check does not stop the program.** `auth_dh.py` prints `False` for a tampered signature, then computes a key anyway. It should stop before deriving one.
2. **The RSA is unpadded.** Real signatures hash and pad the message first, for example with RSA-PSS.
3. **The numbers are far too small.** The RSA modulus is about 265 bits, and real systems use at least 2048.
4. **The larger exchange cannot be signed with the default keys.** Two 51-digit values do not fit under an 80-digit modulus, so `auth_dh.py` stops with an assertion error.
5. **There are no automated tests.** I would start with known-answer tests and tampered-signature cases.

The [write-up](docs/WRITEUP.md#security-review) covers these and a few subtler ones.

## Key takeaways

- Finding good primes is the slow part. Using them is fast.
- A signature proves who sent a value. Proving that it is *recent* takes something extra, which is why Bob echoes Alice's value.
- Parameter sizes depend on each other, so they need planning before any code is written.

## Repository layout

```
src/                  the three programs
docs/WRITEUP.md       algorithms, cost analysis and security review
docs/REDACTION.md     what was removed before publishing
assets/diagrams/      SVG diagrams, light and dark
assets/screenshots/   original terminal output, redacted
Makefile              runs the demo
```

## About this project

This began as university coursework in computer security and ran in an isolated lab VM. I used an LLM to help write the programs, and I ran them myself on the VM to generate all values and timings. The assignment handout and the original key files are not included.

**Joseph Ghormley** · [GitHub](https://github.com/Joseph-Ghormley) · Released under the [MIT License](LICENSE)
