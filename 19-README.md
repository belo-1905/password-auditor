# passaudit

**For educational and defensive use only.** This tool audits passwords you own or are authorised to assess. It does not attempt to log in anywhere, and it never sends a password off the machine.

A password strength and breach-exposure auditor in a single Python file, with a local web interface.

![passaudit running](screenshot.png)

## What it does

- **Estimates the guesses an attacker needs**, not "rules passed". It looks for the shortcuts that actually get passwords cracked: common passwords, dictionary words, names and places, keyboard walks, repeated blocks, sequences, dates and appended years.
- **Checks breach exposure** against the Pwned Passwords corpus using k-anonymity: only the first five characters of the SHA-1 hash leave your machine, and the comparison happens locally.
- **Explains itself**: which pattern is the weak point, time to crack against three attacker models, and concrete suggestions.
- **Two front ends**: a terminal report and a local web interface that works at phone width.

## Quick start

Python 3.8 or newer, standard library only. No installation, no dependencies.

```bash
git clone https://github.com/belo-1905/password-auditor.git
cd password-auditor

# terminal, hidden input
python3 password_auditor.py

# one password from stdin, JSON out
printf 'Summer2026!\n' | python3 password_auditor.py --check --json

# local web interface on http://127.0.0.1:8765
python3 password_auditor.py --serve
```

Skip the network entirely with `--offline`, which turns the breach lookup off and leaves the local estimate.

Example output:

```
  strength   WEAK         [##...]
  entropy    18.6 bits
  guesses    4e+05
  length     11 characters, 95 possible symbols
  breach     not found in known breaches

  what weakens it
    - Built from a common word
    - Under 12 characters

  time to crack
    online, rate limited (10/hour)     5 years
    offline, slow hash (10k/s)         40 seconds
    offline, fast hash (10G/s)         less than a second
```

## How the estimate works

For every password the tool builds a set of candidate "guess paths" and keeps the cheapest one, which is what a real cracker would find first:

| Pattern | What it catches |
| --- | --- |
| Common password list | `password`, `qwerty123`, and leet variants such as `P@ssw0rd` |
| Dictionary and name lists | `summer`, `mohamed`, `bilal` plus their decorations |
| Trailing digits | `word2024` costs the word times 10⁴ |
| Repeated block | `abcabcabc`, `aaaaaaaa` |
| Sequence | `123456`, `abcdef`, `654321` |
| Keyboard walk | `asdfghjkl`, `1qaz2wsx` |
| Dates and years | `12/04/1998`, `...2026` |
| Brute force | the fallback: charset size to the power of length |

The result is converted into guesses and entropy bits, then into crack times for three attacker models: an online service limited to ten attempts an hour, an offline attack on a slow hash, and an offline attack on a fast hash. A score of 0-4 maps to very weak through very strong.

This is a heuristic, not zxcvbn. It is deliberately dependency-free so it runs anywhere Python runs. It will not catch every pattern a full estimator would.

## Privacy

- Passwords are held in memory only. Nothing is written to disk or logged; the access log records the request path, never the body.
- The web interface binds to `127.0.0.1` by default.
- The breach lookup sends `https://api.pwnedpasswords.com/range/<first 5 hash chars>`. The API returns every hash with that prefix; the match happens locally. The service sees a prefix shared by hundreds of thousands of hashes, not your password.
- `--offline` removes the network call completely.

## Tests

```bash
python3 -m unittest -v
```

The breach tests mock the HTTP call, so the suite runs offline.

## Limits

- A password can be strong and still be exposed; the breach check is what catches reuse. Use both.
- A password can pass every check here and still be phished, reused or written on a sticky note.
- Crack-time figures are estimates for a generic attacker. Real hardware and real hash functions vary by orders of magnitude.

## Licence

MIT. See [LICENSE](LICENSE).
