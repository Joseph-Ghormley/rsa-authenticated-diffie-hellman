# Redaction notes

This repository was reviewed before publishing. This page lists categories only.

**Covered in screenshots with solid bars**

- Student ID, and anything derived from it: the encoded message, the signature that decodes back to it, and minimum values taken from its digits
- In the 30-digit run, the generator and the rejected candidates, because they narrow down digits of the ID
- Login name, host address and folder in the shell prompt
- Private keys, their prime factors, and shared secrets

**Left visible on purpose**

- Public keys, public exchange values, signatures over public values, timings and check results

**Replaced in source code**

- The course name and school-specific ID label, now generic. Program logic is unchanged.

**Not included**

- The assignment handout, grades and feedback
- The original key and parameter files, which contain private values. Running the programs creates new ones.
- The original submission notes, which contained identifying details
