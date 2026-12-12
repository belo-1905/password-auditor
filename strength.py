"""Password strength estimation and breach exposure checks.

Dependency-free, zxcvbn-inspired estimator. It does not measure "rules"
(one upper case, one digit); it estimates how many guesses an attacker needs,
accounting for the shortcuts people actually take: dictionary words, common
passwords, names, keyboard walks, repeats, sequences and dates.

Breach checks use the Pwned Passwords range API with k-anonymity: only the
first five characters of a SHA-1 hash leave the machine, never the password.

For educational and defensive use only. Audit passwords you own or are
authorised to test.
"""

from __future__ import annotations

import hashlib
import math
import re
import urllib.error
import urllib.request

COMMON_PASSWORDS = """
123456 password 123456789 12345678 12345 qwerty 1234567 111111 1234567890 123123
abc123 1234 password1 iloveyou 1q2w3e4r 000000 qwerty123 zaq12wsx dragon sunshine
princess letmein 654321 monkey 1qaz2wsx 123321 qwertyuiop 123qwe 7777777 11111111
1234qwer 1q2w3e 1qazxsw2 987654321 666666 88888888 qwertyui 123abc passw0rd
p@ssw0rd p@ssword pass1234 welcome welcome1 admin administrator root toor superman
batman trustno1 master hello freedom whatever baseball football soccer hockey
killer jordan harley ranger hunter buster thomas robert daniel matthew andrew
mustang shadow michelle jennifer nicole ashley jessica charlie donald computer
internet starwars pokemon naruto gandalf merlin chelsea liverpool arsenal
barcelona madrid asdfgh asdfghjkl zxcvbnm zxcvbn 1q2w3e4r5t abcdef abcdefg
letmein1 secret secret123 changeme default guest love12345 123654 147258369
159753 112233 696969 121212 131313 101010 202020 aa123456 a123456 q1w2e3r4
""".split()

NAMES = """
mohamed mohammed mohammad ahmed ahmad mahmoud mustafa mostafa ali omar khaled
khalid hassan hussain hussein ibrahim youssef yusuf karim tarek amr wael samir
hany ramy adel ashraf emad ayman bilal belal nour nora sara mariam maryam fatma
fatima aisha aya mona salma hala dina rania heba yasmin cairo egypt masr giza
alexandria nile habibi marhaba
""".split()

WORDS = """
apple orange banana cherry coffee cookie chocolate pizza burger summer winter
spring flower garden heaven angel devil tiger lion wolf eagle shark falcon
phoenix thunder storm rain snow fire water earth wind diamond silver golden
crystal purple yellow green black white blue red happy lucky sunny smile dream
star moon sun sky ocean river mountain family friend baby honey sweet sugar
candy pearl queen king prince knight soldier captain doctor teacher school
student music guitar piano rock metal jazz dance party holiday travel world
money power future light dark life death blood heart soul mind laptop mobile
phone tablet screen keyboard mouse camera google facebook amazon netflix
youtube twitter instagram snapchat whatsapp telegram github microsoft windows
linux android iphone
""".split()

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                 "qazwsxedcrfvtgbyhnujm")
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl")
LEET = str.maketrans({"4": "a", "3": "e", "1": "l", "0": "o", "5": "s", "7": "t",
                      "8": "b", "9": "g", "@": "a", "$": "s", "!": "i"})
TRAILING = re.compile(r"[\d!@#$%^&*._\-]+$")

RANKS = {p: i + 1 for i, p in enumerate(COMMON_PASSWORDS)}
WORD_RANKS = {w: i + 1 for i, w in enumerate(WORDS)}
NAME_RANKS = {n: i + 1 for i, n in enumerate(NAMES)}

GUESS_RATES = (
    ("online, rate limited (10/hour)", 10 / 3600),
    ("offline, slow hash (10k/s)", 1e4),
    ("offline, fast hash (10G/s)", 1e10),
)
LABELS = ("very weak", "weak", "fair", "strong", "very strong")


def _classes(pw):
    return {"lower": len(re.findall(r"[a-z]", pw)),
            "upper": len(re.findall(r"[A-Z]", pw)),
            "digit": len(re.findall(r"[0-9]", pw)),
            "symbol": len(re.findall(r"[^A-Za-z0-9]", pw))}


def _charset_size(pw):
    c = _classes(pw)
    size = (26 if c["lower"] else 0) + (26 if c["upper"] else 0) + \
           (10 if c["digit"] else 0) + (33 if c["symbol"] else 0)
    return max(size, 1)


def _repeated_unit(pw):
    n = len(pw)
    for size in range(1, n // 2 + 1):
        if n % size == 0:
            unit = pw[:size]
            if unit * (n // size) == pw:
                return unit, n // size
    return pw, 1


def _sequence_run(pw):
    low = pw.lower()
    best = 0
    for seq in SEQUENCES:
        for source in (seq, seq[::-1]):
            for i in range(len(low)):
                for j in range(len(low), i + best, -1):
                    chunk = low[i:j]
                    if len(chunk) > 2 and chunk in source:
                        best = max(best, len(chunk))
                        break
    return best


def _keyboard_walk(pw):
    low = pw.lower()
    if len(low) < 4:
        return False
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - len(low) + 1):
            chunk = row[i:i + len(low)]
            if chunk == low or chunk[::-1] == low:
                return True
    return False


def _looks_like_date(pw):
    digits = re.sub(r"\D", "", pw)
    try:
        if len(digits) == 8:
            if 1 <= int(digits[:2]) <= 31 and 1 <= int(digits[2:4]) <= 12 \
                    and 1900 <= int(digits[4:]) <= 2035:
                return True
            if 1900 <= int(digits[:4]) <= 2035 and 1 <= int(digits[4:6]) <= 12:
                return True
        if len(digits) == 6 and 1 <= int(digits[:2]) <= 31 and 1 <= int(digits[2:4]) <= 12:
            return True
    except ValueError:
        pass
    return False


def _human_time(seconds):
    if seconds < 1:
        return "less than a second"
    units = (("year", 31557600), ("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1))
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value > 1e6:
                return f"{value:.0e} {name}s"
            return f"{value:.0f} {name}{'s' if value >= 2 else ''}"
    return "less than a second"


def estimate(password):
    """Estimate guesses an attacker needs, with findings and suggestions."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    length = len(password)
    if length == 0:
        return {"score": 0, "label": LABELS[0], "entropy_bits": 0.0, "guesses": 1.0,
                "length": 0, "charset_size": 0, "findings": ["Empty password"],
                "suggestions": ["Use at least 12 characters, ideally a passphrase"],
                "crack_times": {n: "less than a second" for n, _ in GUESS_RATES}}

    charset = _charset_size(password)
    classes = _classes(password)
    low = password.lower()
    # Strip trailing digits and punctuation first, so a year such as 2024 is not
    # mangled by leet decoding, then decode the decorations.
    core_low = TRAILING.sub("", low) or low
    core_plain = core_low.translate(LEET)
    digits = re.sub(r"\D", "", password)
    suffix_guesses = 10 ** len(digits) if digits else 1
    candidates = [(float(charset) ** length, "brute force")]

    for form in {low, core_low, core_plain, core_plain.translate(LEET)}:
        if form in RANKS:
            candidates.append((float(RANKS[form]) * (2 if form != low else 1), "common password"))
    for table, kind in ((WORD_RANKS, "dictionary word"), (NAME_RANKS, "name")):
        for form in {core_low, core_plain}:
            if form in table:
                base = float(table[form]) * 2
                if form != low:
                    base *= 2
                if form != core_low:
                    base *= 4
                candidates.append((base * suffix_guesses, kind))
                break

    unit, times = _repeated_unit(password)
    if times > 1 and len(unit) < length:
        candidates.append((float(max(_charset_size(unit) ** len(unit), 2)) * times, "repeated block"))

    run = _sequence_run(password)
    if run >= 3:
        candidates.append((float(charset) ** max(length - run, 0) * 10 * run, "sequence"))

    if _keyboard_walk(password):
        candidates.append((30.0 * length, "keyboard walk"))

    # Decoration rules are relative to the cheapest way to guess the core:
    # an attacker who knows the word still has to try the years and digits.
    best_core = min(c[0] for c in candidates)
    if _looks_like_date(password):
        candidates.append((365.0 * 136 * 12, "date"))
    for year in re.findall(r"(?:19|20)\d{2}", password):
        if 1900 <= int(year) <= 2035:
            candidates.append((best_core * 120, "year"))
            break

    if classes["digit"] == length:
        candidates.append((10.0 ** length, "digits only"))

    guesses, weakest = min(candidates, key=lambda c: c[0])
    guesses = max(guesses, 1.0)
    entropy = math.log2(guesses)
    score = 0 if guesses < 1e3 else 1 if guesses < 1e6 else 2 if guesses < 1e8 else 3 if guesses < 1e11 else 4

    findings = []
    notes = {"common password": "Appears in the list of most-used passwords",
             "dictionary word": "Built from a common word",
             "name": "Built from a common name or place",
             "repeated block": "Repeats the same block",
             "sequence": "Contains a predictable sequence",
             "keyboard walk": "Follows a keyboard pattern",
             "date": "Looks like a date",
             "year": "Contains a likely year",
             "digits only": "Digits only"}
    if weakest in notes:
        findings.append(notes[weakest])
    if length < 8:
        findings.append("Short: under 8 characters")
    elif length < 12:
        findings.append("Under 12 characters")
    if sum(1 for v in classes.values() if v) < 2:
        findings.append("Uses only one character type")

    suggestions = []
    if weakest in ("common password", "dictionary word", "name", "keyboard walk", "sequence", "date"):
        suggestions.append("Avoid words, names, keyboard patterns and dates")
    if length < 12:
        suggestions.append("Use at least 12 characters")
    if length < 16:
        suggestions.append("A four-word passphrase is both longer and easier to remember")
    if score < 3:
        suggestions.append("Generate a random password and store it in a password manager")
    if not suggestions:
        suggestions.append("Keep this password unique to one account")

    return {
        "score": score,
        "label": LABELS[score],
        "entropy_bits": round(entropy, 1),
        "guesses": guesses,
        "length": length,
        "charset_size": charset,
        "weakest_pattern": weakest,
        "findings": findings,
        "suggestions": suggestions,
        "crack_times": {name: _human_time(guesses / rate) for name, rate in GUESS_RATES},
    }


def breach_check(password, timeout=8.0):
    """Count how often a password appears in the Pwned Passwords corpus.

    Only the first five hex characters of the SHA-1 hash are sent; the rest is
    matched locally. Returns {"checked": bool, "count": int, "error": str|None}.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    request = urllib.request.Request(url, headers={
        "User-Agent": "password-auditor (defensive security tool)",
        "Add-Padding": "true",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"checked": False, "count": 0, "error": f"Breach service unreachable: {exc}"}

    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0] == suffix:
            return {"checked": True, "count": int(parts[1]), "error": None}
    return {"checked": True, "count": 0, "error": None}


def audit(password, check_breach=True):
    """Full report: strength estimate plus optional breach exposure."""
    report = estimate(password)
    report["breach"] = (breach_check(password) if check_breach
                        else {"checked": False, "count": 0, "error": "Skipped (offline mode)"})
    if report["breach"]["count"]:
        report["score"] = min(report["score"], 1)
        report["label"] = LABELS[report["score"]]
        report["findings"].insert(0, f"Seen {report['breach']['count']:,} times in known data breaches")
        report["suggestions"].insert(0, "This password is already exposed. Change it wherever it is used")
    report["password_length"] = report.pop("length")
    return report
