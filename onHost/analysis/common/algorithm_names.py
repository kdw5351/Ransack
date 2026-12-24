"""Extract an explicit designation from one identifier, never from nearby events."""
import re

OBSERVED_SOURCES = ("explicit", "observed", "api")
IDENTIFIER_FIELDS = ("algorithm", "alg", "alg_id", "algorithm_name")

# Case-sensitive display names; separators in provider symbols are not significant.
_STREAM = re.compile(r"(x?chacha|x?salsa)[_-]?(8|12|16|20)(?:[/_-]?(8|12))?([_-]?poly1305)?", re.I)
_SUBKEY = re.compile(r"h[-_]?(chacha|salsa)[_-]?20", re.I)
_SUBKEY_SYMBOL = re.compile(r"(?<![a-z0-9])" + _SUBKEY.pattern + r"(?![a-z0-9])", re.I)
_EXTENDED = re.compile(r"(?<![a-z0-9])x[-_](?=(?:chacha|salsa)[_-]?(?:8|12|16|20))", re.I)
_BLOCK = re.compile(r"(aes|aria|camellia|blowfish|bf)(?:[-_]?(128|192|256))?"
                    r"(?:[-_]?(cbc|ctr|gcm|ccm|ecb|cfb(?:128|8|1)?|ofb(?:128)?|xts|ocb|ige|bi[_-]ige"
                    r"|wrap(?:[_-]pad)?))?", re.I)
_SHA = re.compile(r"sha[-_]?([23][-_])?(512[/_-](?:224|256)|224|256|384|512)", re.I)
_DES = re.compile(r"(3des(?:[_-]112)?|des[_-]ede[23]?|des3|des[_-]?x|des)"
                  r"(?:[_-](p?cbc|ecb|cfb(?:64|8|1)?|ofb(?:64)?))?", re.I)
_NAMED = re.compile(r"blake2[bs]|rc[2456]|arc4|xxtea|xtea|tea|md[245]|ripemd[-_]?160"
                    r"|twofish|serpent|seed|skipjack", re.I)
_BASE = {"chacha": "ChaCha", "xchacha": "XChaCha", "salsa": "Salsa", "xsalsa": "XSalsa",
         "aes": "AES", "aria": "ARIA", "camellia": "Camellia",
         "bf": "Blowfish", "blowfish": "Blowfish", "arc4": "RC4",
         "twofish": "Twofish", "serpent": "Serpent", "skipjack": "Skipjack"}
_TOKEN = re.compile(r"(?<![a-z0-9])(?:" + "|".join(
    p.pattern for p in (_SUBKEY, _STREAM, _BLOCK, _SHA, _DES, _NAMED)) + r")(?![a-z0-9])", re.I)


def split(name):
    """Return the reporting family and the full observed name, if specific."""
    name = _EXTENDED.sub("X", name)
    if match := _SUBKEY.fullmatch(name):
        return "H" + _BASE[match[1].lower()] + "20", ""
    if re.fullmatch(r"corrected[ _-]+block[ _-]+tea", name, re.I):
        return "XXTEA", "XXTEA"
    if re.fullmatch(r"des[_-]xcbc", name, re.I):
        return "DES", "DESX-CBC"
    if name.lower() in ("chacha", "salsa"):
        return ("ChaCha" if name.lower() == "chacha" else "Salsa20"), ""
    if name.upper().endswith(("-IETF", "_IETF")) and _STREAM.fullmatch(name[:-5]):
        family, detail = split(name[:-5])
        return (family, detail + "-IETF") if detail else (name, "")
    if match := _STREAM.fullmatch(name):
        stem, turns, reduced, mac = match.groups()
        prefix = _BASE[stem.lower()]
        if reduced and (not prefix.endswith("Salsa") or turns != "20"):
            return name, ""
        detail = prefix + turns + ("/" + reduced if reduced else "") + ("-Poly1305" if mac else "")
        return ("ChaCha" if prefix.endswith("ChaCha") else "Salsa20"), detail
    if match := _BLOCK.fullmatch(name):
        family = _BASE[match[1].lower()]
        mode = (match[3] or "").upper().replace("_", "-")
        detail = "-".join(x for x in (family, match[2], mode) if x)
        return family, detail if detail != family else ""
    if match := _SHA.fullmatch(name):
        if (match[1] or "").startswith("3"):
            # Existing result sets index SHA-3 by the digest size.
            exact = "SHA3-" + match[2]
            return (exact, exact) if len(match[2]) == 3 else (name, "")
        return "SHA-2", "SHA-" + re.sub("[-_]", "/", match[2])
    if match := _DES.fullmatch(name):
        base = match[1].upper().replace("-", "_")
        if base == "DES_X":
            base = "DESX"
        elif base.startswith("DES_"):
            base = "3DES" if base.endswith("3") else "3DES_112"
        elif base == "DES3":
            base = "3DES"
        family = "DES" if base in ("DES", "DESX") else "3DES"
        detail = base + ("-" + match[2].upper() if match[2] else "")
        return family, detail if detail != family else ""
    if _NAMED.fullmatch(name):
        if name.lower().startswith("blake2"):
            return "BLAKE2" + name[-1].lower(), ""
        if name.lower().startswith("ripemd"):
            return "RIPEMD-160", ""
        return _BASE.get(name.lower(), name.upper()), ""
    if name.startswith("3DES (") or name.startswith("DES ("):
        return name.split()[0], name
    if name.startswith(("RC4 (", "Blowfish (", "Kuznyechik (")):
        return name.partition(" (")[0], name
    return name, ""


def subkey_symbol(symbol):
    return bool(_SUBKEY_SYMBOL.search(symbol))


def stream_bases(symbol):
    """Prevent a component of a subkey identifier from becoming another cipher."""
    symbol = _SUBKEY_SYMBOL.sub("", _EXTENDED.sub("X", symbol))
    return re.findall(r"(?<![a-z0-9])(chacha|salsa|aesni)(?![a-z0-9])", symbol.lower())


def from_api(symbol):
    """A combined construction requires a single explicit symbol."""
    # Normalize provider syntax within a single name. Do not combine two events.
    symbol = _EXTENDED.sub("X", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])des_xcbc(?=_|$)", "desx_cbc", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])curve25519(?=x(?:chacha|salsa)20poly1305)", "curve25519_", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])corrected[ _-]+block[ _-]+tea(?=_|$)", "xxtea", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])(xxtea|xtea|tea|desx|x(?:chacha|salsa)20(?:poly1305)?)"
                    r"(?:encrypt|decrypt)(?=$|_)", r"\1", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])des_ecb([23])(?=_|$)", r"des_ede\1_ecb", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])aes_unwrap_key$", "aes_wrap", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])(aes|aria|camellia|des3?|blowfish)_crypt_", r"\1_", symbol)
    symbol = re.sub(r"(?i)(cbc|ctr|gcm|ecb|ccm)(?:_mode)?<(aes|aria|camellia)>", r"\2_\1", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])([a-z0-9]+)(?:encryption|decryption)(?=$|::)", r"\1", symbol)
    symbol = re.sub(r"(?i)(?<![a-z0-9])hmac(?=sha)", "hmac_", symbol)
    for match in _TOKEN.finditer(symbol):
        family, detail = split(match[0])
        if family == "SEED" and not re.search(r"(?i)(?:^|_)seed_(?:encrypt|decrypt|cbc|ecb|set_key)", symbol):
            # A seed for a PRNG does not identify the SEED block cipher.
            continue
        if (detail or family in {"3DES", "DES", "Blowfish", "AES", "Camellia", "ARIA"}
                or _SUBKEY.fullmatch(match[0]) or _NAMED.fullmatch(match[0])):
            yield family, detail or family


def conflicting(labels):
    """Treat incompatible parameters on one observation as contradictory.

    A general family and a more precise identifier are compatible. The
    individual observations remain separate, never a synthetic combination.
    """
    versions, modes, widths = set(), set(), set()
    for value in labels:
        family, detail = split(value)
        if not detail:
            continue
        if family in ("ChaCha", "Salsa20"):
            identity = detail.partition("-")[0]
            if identity in ("Salsa8", "Salsa12"):
                identity = "Salsa20/" + identity[5:]
            versions.add(identity)
        elif _BLOCK.fullmatch(detail) or _DES.fullmatch(detail):
            _, _, params = detail.partition("-")
            width, _, mode = params.partition("-")
            if width.isdigit():
                widths.add(width)
            else:
                mode = params
            if mode:
                modes.add(mode)
    return any(len(s) > 1 for s in (versions, modes, widths))


def describe(item):
    return [f"{v['name']} ({v['status']}, {v['source']})"
            for v in item.get("variants", ())]
