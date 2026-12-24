"""Structural checks for captured cryptographic material.

Based on aeskeyfind, wannakey, Microsoft blob layouts and AvaddonDecryptor.
Unconfirmed structures remain separate from material used in recovery cases.
"""
from __future__ import annotations

import math
import struct
from collections import Counter

from .handle_lifetime import _positive_count, has_effect


# AES schedule constraints adapted from makomk/aeskeyfind (Halderman et al., 2008).
# The 128- and 256-bit checks use different threshold comparisons.
AESKEYFIND_THRESHOLD = 10            # aeskeyfind.c:29 DEFAULT_THRESHOLD verbatim.
AESKEYFIND_MIN_LEN = 240            # aeskeyfind.c:329 / 334

# FIPS-197 S-box (used by both port and aeskeyfind for key_core).
_SBOX = bytes((
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B,
    0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26,
    0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2,
    0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
    0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED,
    0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F,
    0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
    0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC,
    0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14,
    0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
    0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D,
    0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F,
    0x4B, 0xBD, 0x8B, 0x8A, 0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
    0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F,
    0xB0, 0x54, 0xBB, 0x16,
))

# FIPS 197 Rcon values indexed by round, starting at 1.
_RCON = (0x00,       # rcon[0] unused
         0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
         0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D)


def _popcount8(b: int) -> int:
    return bin(b & 0xFF).count("1")


def _key_core_128(word: int, round_idx: int) -> int:
    """aeskeyfind key_core (aes.h:8-16) -- byte-permuted SubWord + Rcon XOR
    on byte 0. Matches FIPS-197 RotWord+SubWord+Rcon when seed is stored
    in little-endian uint32 order on x86 (which is aeskeyfind's host)."""
    # Combine the byte rotation and S-box substitution.
    b0 = _SBOX[(word >> 8)  & 0xFF]
    b1 = _SBOX[(word >> 16) & 0xFF]
    b2 = _SBOX[(word >> 24) & 0xFF]
    b3 = _SBOX[ word        & 0xFF]
    t = (b3 << 24) | (b2 << 16) | (b1 << 8) | b0
    return t ^ _RCON[round_idx]


def _sbox_word(word: int) -> int:
    """aes.h:21-26 sbox_bytes: SubWord without RotWord; used at AES-256
    column-4 events."""
    b0 = _SBOX[ word        & 0xFF]
    b1 = _SBOX[(word >> 8)  & 0xFF]
    b2 = _SBOX[(word >> 16) & 0xFF]
    b3 = _SBOX[(word >> 24) & 0xFF]
    return (b3 << 24) | (b2 << 16) | (b1 << 8) | b0


def _popcount_word(w: int) -> int:
    """Popcount of a 32-bit word."""
    return (_popcount8(w & 0xFF) + _popcount8((w >> 8) & 0xFF)
            + _popcount8((w >> 16) & 0xFF) + _popcount8((w >> 24) & 0xFF))


# AES-128 schedule variants use the InvMixColumns and reverse-order flags
# from aeskeyfind.c (TWEAK_INVMIXCOLUMN and TWEAK_REVERSE_ORDER).

def _build_gf_table(c: int) -> list:
    """Build GF(2^8) multiplication-by-c lookup table.
    AES polynomial 0x1B (FIPS-197 §4.2). Verified vs aeskeyfind aes.h GF tables.
    """
    tbl = [0] * 256
    for a in range(256):
        result = 0
        x = a
        y = c
        for _ in range(8):
            if y & 1:
                result ^= x
            x = ((x << 1) ^ 0x1B) & 0xFF if (x & 0x80) else (x << 1) & 0xFF
            y >>= 1
        tbl[a] = result & 0xFF
    return tbl


_GF02 = _build_gf_table(2)


def _restore_schedule(words: list[int]) -> list[int]:
    """Undo the stored InvMixColumns on intermediate AES-128 round keys."""
    out = words.copy()
    for j in range(4, 40):
        w = words[j]
        a, b, c, d = w & 255, (w >> 8) & 255, (w >> 16) & 255, w >> 24
        parity = (a ^ b ^ c ^ d) * 0x01010101
        out[j] = (w ^ parity ^ _GF02[a ^ b] ^ (_GF02[b ^ c] << 8)
                  ^ (_GF02[c ^ d] << 16) ^ (_GF02[d ^ a] << 24))
    return out


def _apply_reverse_128(map_: list) -> list:
    """Reverse round-key block order for AES-128 (11 round keys × 4 words).

    Used by decrypt-optimised schedulers that walk the schedule in reverse
    (aeskeyfind.c:34 TWEAK_REVERSE_ORDER). Round block r in the input
    becomes block (10 - r) in the output."""
    out = [0] * 44
    for r in range(11):
        for c in range(4):
            out[r * 4 + c] = map_[(10 - r) * 4 + c]
    return out


def _aes128_constraint_xor(map_: list, threshold: int) -> int:
    """One AES-128 constraint accumulation pass (aeskeyfind.c:226-249).

    Returns the running xor sum across rows 1..10. Exits early once the
    accumulated count exceeds `threshold` (aeskeyfind.c:246 verbatim)."""
    xor_128 = 0
    for row in range(1, 11):
        for column in range(4):
            if column == 0:
                constraint = (_key_core_128(map_[4 * row - 1], row)
                              ^ map_[4 * (row - 1)]
                              ^ map_[4 * row])
            else:
                constraint = (map_[4 * row + column - 1]
                              ^ map_[4 * (row - 1) + column]
                              ^ map_[4 * row + column])
            xor_128 += _popcount_word(constraint)
            if xor_128 > threshold:
                return xor_128
        if xor_128 >= threshold:
            return xor_128
    return xor_128


def aeskeyfind_scan(data: bytes, threshold: int = AESKEYFIND_THRESHOLD) -> list[dict]:
    """Check AES-128 schedule variants and forward AES-256 using XOR constraints."""
    # A complete AES-128 schedule can fit without a full AES-256 window.
    if not data or len(data) < 176:
        return []
    hits: list[dict] = []
    n = len(data) - AESKEYFIND_MIN_LEN
    # Include the last complete window.

    # Use a sliding histogram to reject repetitive windows before decoding words.
    if len(data) >= 176:
        _hist256 = [0] * 256
        for _b in data[:176]:
            _hist256[_b] += 1
    else:
        _hist256 = None
    for i in range(n + 1):
        if _hist256 is not None and max(_hist256) > 8:
            if i + 176 < len(data):
                _hist256[data[i]] -= 1
                _hist256[data[i + 176]] += 1
            continue
        try:
            map_ = list(struct.unpack_from("<60I", data, i))
        except struct.error:
            break
        if _hist256 is None and max(Counter(data[i:i + 176]).values()) > 8:
            continue
        xor_256 = 0
        for row in range(1, 8):       # rows 1..7
            for column in range(8):
                if row == 7 and column == 4:   # aeskeyfind.c:200 partial-row break (verbatim)
                    break
                if column == 0:
                    # FIPS-197 KeyExpansion col-0: SubWord(RotWord(W[i-1])) ^ Rcon ^ W[i-Nk]
                    constraint = (_key_core_128(map_[8 * row - 1], row)
                                  ^ map_[8 * (row - 1)]
                                  ^ map_[8 * row])
                elif column == 4:
                    # AES-256 col-4: SubWord(W[i-1]) ^ W[i-Nk]
                    constraint = (_sbox_word(map_[8 * row + 3])
                                  ^ map_[8 * (row - 1) + 4]
                                  ^ map_[8 * row + 4])
                else:
                    constraint = (map_[8 * row + column - 1]
                                  ^ map_[8 * (row - 1) + column]
                                  ^ map_[8 * row + column])
                xor_256 += _popcount_word(constraint)
                if xor_256 > threshold:        # aeskeyfind.c:214 early break
                    break
            if xor_256 > threshold:
                break
        if xor_256 <= threshold:               # aeskeyfind.c:217  (<= for 256)
            hits.append({
                "offset":   i,
                "key_bits": 256,
                "errors":   xor_256,
                "key_hex":  bytes(data[i:i + 32]).hex(),
            })
        # Advance the histogram on both the accepted and skipped paths.
        if _hist256 is not None and i + 176 < len(data):
            _hist256[data[i]] -= 1
            _hist256[data[i + 176]] += 1

    # Check all four AES-128 layout variants.
    n128 = len(data) - 176
    if len(data) >= 176:
        _hist128 = [0] * 256
        for _b in data[:176]:
            _hist128[_b] += 1
    else:
        _hist128 = None
    for i in range(n128 + 1):
        if _hist128 is not None and max(_hist128) > 8:
            if i + 176 < len(data):
                _hist128[data[i]] -= 1
                _hist128[data[i + 176]] += 1
            continue
        try:
            map_ = list(struct.unpack_from("<44I", data, i))
        except struct.error:
            break
        if _hist128 is None and max(Counter(data[i:i + 176]).values()) > 8:
            continue
        # Keep the layout with the smallest constraint error.
        best_xor = threshold + 1
        best_tweak = 0
        restored = None
        for tweak in range(4):
            if tweak & 1 and restored is None:
                restored = _restore_schedule(map_)
            test_map = restored if tweak & 1 else map_
            if tweak & 2:
                test_map = _apply_reverse_128(test_map)
            xor_128 = _aes128_constraint_xor(test_map, threshold)
            if xor_128 < best_xor:
                best_xor = xor_128
                best_tweak = tweak
                if best_xor == 0:
                    break    # perfect match — short-circuit remaining tweaks
        if best_xor < threshold:               # aeskeyfind.c:249  (< for 128)
            hits.append({
                "offset":   i,
                "key_bits": 128,
                "errors":   best_xor,
                "tweak":    best_tweak,   # 0=forward / 1=InvMix / 2=Reverse / 3=both
                # Round zero occupies the final block in a reversed schedule.
                "key_hex":  bytes(data[i + 160:i + 176] if (best_tweak & 0x2)
                                  else data[i:i + 16]).hex(),
            })
        if _hist128 is not None and i + 176 < len(data):
            _hist128[data[i]] -= 1
            _hist128[data[i + 176]] += 1

    return hits


# Guinet (2017), wannakey search_primes.cpp and tools.cpp.
# Use the wannakey entropy threshold on captured regions.
WANAKIWI_STRIDE       = 4
WANAKIWI_PRIME_BYTES  = 128    # RSA-2048 default; parametrise per modulus
WANAKIWI_MIN_ENTROPY  = 0.7    # wannakey hardcoded; wanakiwi default 0.5


def _normalized_shannon(window: bytes) -> float:
    """Faithful port of wannakey/wannakey/wkey/tools.cpp:44-62 normalizedEntropy:

        for each nonzero count c: H += p * ln(p)
        return -H / ln(256.0)

    Yields entropy in [0, 1].
    """
    if not window:
        return 0.0
    counts = Counter(window)
    n = len(window)
    H = 0.0
    for c in counts.values():
        p = c / n
        H += p * math.log(p)
    if H == 0.0:                # avoid -0.0
        return 0.0
    return -H / math.log(256.0)


def wanakiwi_prime_scan(data: bytes,
                        modulus_int: int,
                        prime_bytes: int = WANAKIWI_PRIME_BYTES,
                        stride: int = WANAKIWI_STRIDE,
                        min_entropy: float = WANAKIWI_MIN_ENTROPY) -> list[dict]:
    """Verbatim port of wannakey/wannakey/wkey/search_primes.cpp:32-90.

    For each PALIGN-aligned offset, take a PrimeSize byte window, check
    entropy, then test BOTH little- and big-endian interpretations against
    `N % candidate == 0`. No bit-length / parity / Miller-Rabin gate --
    those are wanakiwi's *port-level* additions (RSA_check_key in
    rsautil.c:57); the wannakey gating test is divisibility alone.
    """
    if not data or modulus_int <= 0 or len(data) < prime_bytes:
        return []
    hits: list[dict] = []
    # Stop at the last complete aligned window.
    len_stop = ((len(data) - prime_bytes) // stride) * stride
    for offset in range(0, len_stop + 1, stride):
        window = data[offset:offset + prime_bytes]
        if _normalized_shannon(window) < min_entropy:
            continue
        # Test both byte orders.
        for endian in ("little", "big"):
            cand = int.from_bytes(window, endian)
            if cand <= 1:
                continue
            # RSA prime factors are odd.
            if cand & 1 == 0:
                continue
            if modulus_int % cand == 0 and cand != modulus_int:
                hits.append({
                    "offset":  offset,
                    "endian":  endian,
                    "bit_len": cand.bit_length(),
                })
                break       # one endian per offset is enough
    return hits


# CNG BCRYPT_RSAKEY_BLOB has six ULONG fields before its payload (bcrypt.h).
_BCRYPT_MAGICS = {
    b"RSA3": ("full_private",  True),
    b"RSA2": ("half_private",  True),
    b"RSA1": ("public",         False),
}
_BCRYPT_VALID_BITS = {1024, 2048, 3072, 4096}


def _rsa_issue(raw, e, bits, private, full, order):
    """Check integer consistency without returning the captured values."""
    from Crypto.Util.number import isPrime

    size = bits // 8
    half = size // 2
    n = int.from_bytes(raw[:size], order)
    if n.bit_length() != bits or n % 2 == 0 or not 1 < e < n or e % 2 == 0 or math.gcd(e, n) != 1:
        return "invalid modulus or public exponent"
    if not private:
        return ""
    p = int.from_bytes(raw[size:size+half], order)
    q = int.from_bytes(raw[size+half:2*size], order)
    if p <= 2 or q <= 2 or p == q or p*q != n:
        return "inconsistent private factors"
    period = math.lcm(p-1, q-1)
    if math.gcd(e, period) != 1:
        return "exponent incompatible with factors"
    if full:
        tail = raw[2*size:]
        dp, dq, coeff = (int.from_bytes(tail[i:i+half], order)
                         for i in range(0, 3*half, half))
        d = int.from_bytes(tail[3*half:], order)
        if (not 1 < d < n or d*e % period != 1 or dp != d % (p-1)
                or dq != d % (q-1) or not 0 < coeff < p or coeff*q % p != 1):
            return "inconsistent private exponent or CRT fields"
    if not isPrime(p) or not isPrime(q):
        return "composite private factor"
    return ""


def _rsa_records(data, legacy, hints=None):
    """Yield (metadata, modulus) for complete public or consistent private blobs."""
    markers = (b"\x06\x02\x00\x00", b"\x07\x02\x00\x00") if legacy else _BCRYPT_MAGICS
    for marker in markers:
        start = 0
        while True:
            off = data.find(marker, start)
            if off < 0:
                break
            start = off + 1
            if legacy:
                if off + 12 > len(data):
                    continue
                alg = struct.unpack_from("<I", data, off + 4)[0]
                private = marker[0] == 7
                magic = b"RSA2" if private else b"RSA1"
                if alg not in _CRYPTOAPI_RSA_ALGS or data[off+8:off+12] != magic:
                    continue
                full = private
                endian = "little"
                head = 20
            else:
                if (off >= 8 and data[off-8:off-4] in (b"\x06\x02\0\0", b"\x07\x02\0\0")
                        and struct.unpack_from("<I", data, off-4)[0] in _CRYPTOAPI_RSA_ALGS):
                    continue
                magic = marker
                _, private = _BCRYPT_MAGICS[magic]
                full = magic == b"RSA3"
                endian = "big"
                head = 24
            source = "cryptoapi" if legacy else "bcrypt"
            def hint(reason):
                if hints is not None:
                    hints.append(dict(kind=source + "_rsa_blob", reason=reason,
                                      offset=off, magic=magic.decode("ascii")))

            if off + head > len(data):
                hint("truncated RSA header")
                continue
            if legacy:
                bits, e = struct.unpack_from("<II", data, off+12)
                size = bits // 8
                fmt = "PRIVATEKEYBLOB" if private else "PUBLICKEYBLOB"
                extra = dict(format="MS_CRYPTOAPI_" + fmt, pub_exp=e)
            else:
                bits, ne, size, p1, p2 = struct.unpack_from("<5I", data, off+4)
                prime_len = bits // 16 if private else 0
                if (not 1 <= ne <= 8 or size != bits // 8 or p1 != prime_len or p2 != prime_len):
                    hint("inconsistent RSA header lengths")
                    continue
                e = int.from_bytes(data[off+head:off+head+ne], endian)
                head += ne
                extra = dict(kind=_BCRYPT_MAGICS[magic][0], cb_pub_exp=ne,
                             cb_mod=size, cb_prime=p1)
            if bits not in _BCRYPT_VALID_BITS:
                hint("unsupported RSA width")
                continue
            length = head + size + (size if private else 0) + (5 * (size // 2) if full else 0)
            if off + length > len(data):
                hint("truncated RSA payload")
                continue
            raw = data[off+head:off+length]
            issue = _rsa_issue(raw, e, bits, private, full, endian)
            if issue:
                hint(issue)
                continue
            result = dict(offset=off, magic=magic.decode("ascii"), bit_length=bits,
                          blob_size=length, is_private=private, validated=True, **extra)
            yield result, int.from_bytes(raw[:size], endian)


def bcrypt_rsa_blob_scan(data: bytes, *, hints=None) -> list[dict]:
    """Validate complete CNG RSA blobs, recording format-only clues separately."""
    return [r for r, _ in _rsa_records(data or b"", False, hints)]


# CryptoAPI PLAINTEXTKEYBLOB (Microsoft, Base Provider Key BLOBs).
# Require a key length consistent with the header's ALG_ID.
_CALG_SYMMETRIC = {
    0x6601: ("DES",      (8,)),
    0x6603: ("3DES",     (24,)),
    0x6609: ("3DES_112", (16,)),
    0x6602: ("RC2",      tuple(range(5, 17))),
    0x6801: ("RC4",      tuple(range(5, 33))),
    0x660E: ("AES_128",  (16,)),
    0x660F: ("AES_192",  (24,)),
    0x6610: ("AES_256",  (32,)),
    0x6611: ("AES",      (16, 24, 32)),
}
_PLAINTEXT_KEY_HDR = b"\x08\x02\x00\x00"


def plaintext_key_blob_scan(data: bytes) -> list[dict]:
    """Scan for CryptoAPI PLAINTEXTKEYBLOB structures (MS Learn verbatim).

    Accepts a hit only when the ALG_ID is a known symmetric CALG, the
    declared key length is one the algorithm actually takes, and the whole
    payload fits in the buffer. A key whose bytes are all identical (an
    all-zero or filled buffer) is rejected: that is uninitialised memory
    shaped like a header, not captured key material.
    """
    if not data or len(data) < 12:
        return []
    hits: list[dict] = []
    i = 0
    dl = len(data)
    while True:
        i = data.find(_PLAINTEXT_KEY_HDR, i)
        if i < 0 or i + 12 > dl:
            break
        alg_id, key_len = struct.unpack_from("<II", data, i + 4)
        ent = _CALG_SYMMETRIC.get(alg_id)
        if ent and key_len in ent[1] and i + 12 + key_len <= dl:
            key = data[i + 12:i + 12 + key_len]
            if len(set(key)) > 1:
                hits.append({
                    "offset":   i,
                    "alg":      "CALG_" + ent[0],
                    "alg_id":   alg_id,
                    "key_size": key_len,
                    "key_hex":  key.hex(),
                    "format":   "MS_CRYPTOAPI_PLAINTEXTKEYBLOB",
                })
        i += 1
    return hits


# Look for a contiguous sigma or tau marker followed by candidate bytes.
_SIGMA_KEYLEN = {b"expand 32-byte k": 32, b"expand 16-byte k": 16}


def chacha_state_scan(data: bytes, *, hints=None, observed=()) -> list[dict]:
    """Check full contiguous states, separating markers from corroborated material."""
    hits = []
    for marker, size in _SIGMA_KEYLEN.items():
        start = 0
        while (i := data.find(marker, start)) >= 0:
            start = i + 1
            body = data[i+16:i+64]
            candidate = body[:size]
            if len(body) < 48:
                reason = "incomplete 64-byte state"
            elif len(set(candidate)) < size // 2:
                reason = "unpopulated or repetitive key area"
            elif size == 16 and body[:16] != body[16:32]:
                reason = "inconsistent repeated key area"
            elif size == 32 and candidate.hex() not in observed:
                reason = "contiguous marker without independent key evidence"
            else:
                hits.append(dict(offset=i, alg=f"ChaCha-{size * 8}",
                                 constant=marker.decode("ascii"), key_size=size,
                                 key_hex=candidate.hex(), tail_hex=body[32:].hex(),
                                 format="BERNSTEIN_INITIAL_STATE", validated=True))
                continue
            if hints is not None:
                hints.append(dict(kind="chacha_state", reason=reason, offset=i))
    return hits


# AvaddonDecryptor (Yuste and Pastrana, 2021), main.py lines 88–91 and 193.
# Record the x86 pointer as a structural hint without dereferencing it.
_AVADDON_PATTERN = bytes.fromhex("10660000" "01000000" "20000000")


def avaddon_session_key_scan(data: bytes, *, base=0, hints=None) -> list[dict]:
    """Require the referenced bytes within this same capture."""
    hits = []
    start = 0
    while (off := data.find(_AVADDON_PATTERN, start)) >= 0:
        start = off + 1
        if off + 16 > len(data):
            reason = "incomplete descriptor"
        else:
            ptr = struct.unpack_from("<I", data, off+12)[0]
            pos = ptr - base
            if (base and 0 < ptr < 0x80000000 and 0 <= pos <= len(data)-32
                    and (pos+32 <= off or pos >= off+16) and len(set(data[pos:pos+32])) > 1):
                hits.append(dict(offset=off, alg="CALG_AES_256", key_size=32,
                                 key_ptr=ptr, key_offset=pos))
                continue
            reason = "descriptor without an observed 32-byte target"
        if hints is not None:
            hints.append(dict(kind="avaddon_session", reason=reason, offset=off))
    return hits


# Legacy CryptoAPI PRIVATEKEYBLOB.
_CRYPTOAPI_RSA_ALGS = {
    0x0000A400,  # CALG_RSA_KEYX  (wincrypt.h)
    0x00002400,  # CALG_RSA_SIGN  (wincrypt.h)
}


def cryptoapi_rsa_blob_scan(data: bytes, *, hints=None) -> list[dict]:
    """Validate CryptoAPI RSA blobs, including public-only structures."""
    return [r for r, _ in _rsa_records(data or b"", True, hints)]


def _snapshot_bytes(trace_dir, snap):
    from .residue_scanner import _read_snapshot_bytes

    if not trace_dir or not has_effect(snap):
        return b""
    name = snap.get("snapshot_file")
    if not isinstance(name, str):
        return b""
    try:
        raw = _read_snapshot_bytes(trace_dir, name)
    except (OSError, ValueError):
        return b""
    observed = snap.get("snapshot_bytes")
    if observed is None:
        return raw
    if isinstance(observed, str) and observed.isdecimal() and len(observed) <= 20:
        observed = int(observed)
    return raw[:observed] if type(observed) is int and observed >= 0 else b""


def _moduli_from_snapshot_blobs(bundle: dict) -> list[int]:
    """Only validated blobs may supply moduli to the factor scan."""
    out = []
    for snap in bundle.get("keybirth_snapshots") or ():
        raw = _snapshot_bytes(bundle.get("trace_dir"), snap)
        for legacy in (True, False):
            out.extend(n for _, n in _rsa_records(raw, legacy))
    return out


_EXPORT_APIS = frozenset({"BCryptExportKey", "NCryptExportKey", "CryptExportKey", "CPExportKey"})


def exported_private_blobs(signatures):
    """Yield the exact observations that qualify for the RC-01 export check."""
    for bucket in ("bcrypt_rsa_blob_hits", "cryptoapi_rsa_blob_hits"):
        for hit in signatures.get(bucket) or ():
            if (hit.get("validated") is True and hit.get("is_private") is True
                    and hit.get("exported") is True):
                yield hit


def _matches_export(snapshot, hit, exports):
    """Link an output blob to one export, never to an unrelated heap observation."""
    from ..loaders import _hex_int

    length = _positive_count(snapshot.get("reported_len"))
    if (snapshot.get("event_kind") != "deriv_key_export" or snapshot.get("api") not in _EXPORT_APIS
            or not has_effect(snapshot) or hit.get("offset") != 0
            or hit.get("validated") is not True or hit.get("is_private") is not True
            or not 0 < _positive_count(hit.get("blob_size")) <= length):
        return False
    address = _hex_int(snapshot.get("buf"))
    if "buf" in snapshot and not address:
        return False
    tag = _positive_count(snapshot.get("tag"))
    matches = 0
    for event in exports:
        if (event.get("api") != snapshot.get("api") or event.get("kind") != "key_export"
                or event.get("ev") != "deriv" or _positive_count(event.get("out_len")) != length
                or not has_effect(event)):
            continue
        target, child = _hex_int(event.get("out_buf")), _positive_count(event.get("child"))
        if "out_buf" in event and not target:
            continue
        if (address and target and address != target) or (tag and child and tag != child):
            continue
        if any(str(event[k]) != str(snapshot[k]) for k in ("tid", "pid", "session", "call_id")
               if event.get(k) is not None and snapshot.get(k) is not None):
            continue
        if ((address and address == target) or (tag and tag == child)
                or (snapshot.get("call_id") is not None and snapshot.get("call_id") == event.get("call_id"))):
            matches += 1
            if matches > 1:
                return False
    return matches == 1


def _legacy_blobs(bundle):
    """Some older collectors stored the entire buffer in the event."""
    for blob in (bundle.get("crypto_summary") or {}).get("asym_blobs") or ():
        if not has_effect(blob):
            continue
        try:
            raw = bytes.fromhex(blob.get("hex") or "")
        except (TypeError, ValueError):
            continue
        side = "out_len" if blob.get("source") == "out_buf" else "in_len"
        if blob.get(side) is not None:
            raw = raw[:_positive_count(blob.get(side))]
        for legacy in (True, False):
            for hit, modulus in _rsa_records(raw, legacy):
                if hit["offset"]:
                    continue
                hit.update(source="legacy_event", api=blob.get("api"))
                if (hit["is_private"] and side == "out_len" and blob.get("kind") == "key_export"
                        and blob.get("api") in _EXPORT_APIS):
                    hit["exported"] = True
                key = "cryptoapi_rsa_blob_hits" if legacy else "bcrypt_rsa_blob_hits"
                yield key, hit, modulus


def _extract_rsa_moduli_from_chain(bundle: dict) -> list[int]:
    return [n for _, _, n in _legacy_blobs(bundle)] + _moduli_from_snapshot_blobs(bundle)


def rsa_blob_counts(bucket, hits):
    """Count observations by structure type. Export links are a subset of private hits."""
    private = public = exported = 0
    for hit in hits:
        if hit.get("validated") is not True:
            continue
        if hit.get("is_private") is True:
            private += 1
            exported += int(hit.get("exported") is True)
        elif hit.get("is_private") is False:
            public += 1
    return {bucket + "_count": len(hits),
            bucket + "_public_count": public,
            bucket + "_private_count": private,
            bucket + "_private_exported_count": exported}


def scan_all_snapshots(bundle: dict) -> dict:
    """Run every byte-pattern scanner over every key_residue snapshot
    file. Returns aggregate hit lists per scanner."""
    snaps = bundle.get("keybirth_snapshots") or []
    trace_dir = bundle["trace_dir"]
    legacy = list(_legacy_blobs(bundle))
    moduli = [n for _, _, n in legacy] + _moduli_from_snapshot_blobs(bundle)
    exports = [ev for ev in bundle.get("crypto_events") or ()
               if ev.get("kind") == "key_export" and ev.get("api") in _EXPORT_APIS
               and ev.get("ev") == "deriv" and has_effect(ev)]
    # Preserve duplicate observations in counts and output order.
    distinct_moduli = tuple(dict.fromkeys(moduli))
    from .key_evidence import captured_values
    from ..loaders import _hex_int

    observed = captured_values(bundle.get("crypto_summary") or {})
    agg = {
        "structure_hints": [],
        "aeskeyfind_hits":      [],
        "bcrypt_rsa_blob_hits": [],
        "cryptoapi_rsa_blob_hits":   [],
        "avaddon_session_hits": [],
        "plaintext_key_blob_hits":  [],
        "chacha_state_hits":    [],
        "wanakiwi_prime_hits":  [],
        "rsa_moduli_in_chain":  len(moduli),
        "snapshots_scanned":    0,
    }
    for bucket, hit, _ in legacy:
        agg[bucket].append(hit)
    for snap_meta in snaps:
        if not has_effect(snap_meta):
            continue
        rel = snap_meta.get("snapshot_file")
        if not rel:
            continue
        data = _snapshot_bytes(trace_dir, snap_meta)
        hints = []
        if not data:
            continue
        agg["snapshots_scanned"] += 1
        for h in aeskeyfind_scan(data):
            h["snapshot_file"] = rel
            agg["aeskeyfind_hits"].append(h)
        for bucket, scan in (("bcrypt_rsa_blob_hits", bcrypt_rsa_blob_scan),
                             ("cryptoapi_rsa_blob_hits", cryptoapi_rsa_blob_scan)):
            for h in scan(data, hints=hints):
                h["snapshot_file"] = rel
                if h["is_private"]:
                    h["exported"] = _matches_export(snap_meta, h, exports)
                agg[bucket].append(h)
        for h in avaddon_session_key_scan(data, base=_hex_int(snap_meta.get("buf")), hints=hints):
            h["snapshot_file"] = rel
            agg["avaddon_session_hits"].append(h)
        for h in plaintext_key_blob_scan(data):
            h["snapshot_file"] = rel
            agg["plaintext_key_blob_hits"].append(h)
        for h in chacha_state_scan(data, hints=hints, observed=observed):
            h["snapshot_file"] = rel
            agg["chacha_state_hits"].append(h)
        agg["structure_hints"].extend(dict(h, snapshot_file=rel) for h in hints)
        # Only the work is shared. Never reuse matches across snapshots.
        matches = {}
        for N in distinct_moduli:
            # Size each factor window from the corresponding modulus.
            mod_bytes = (N.bit_length() + 7) // 8
            pb = mod_bytes // 2
            found = wanakiwi_prime_scan(data, N, prime_bytes=pb)
            if not found:
                continue
            for h in found:
                h["snapshot_file"] = rel
                h["modulus_bits"] = N.bit_length()
                h["prime_bytes"]  = pb
            matches[N] = found
        if matches:
            for N in moduli:
                for h in matches.get(N, ()):
                    agg["wanakiwi_prime_hits"].append(h.copy())
    agg["structure_hint_count"] = len(agg["structure_hints"])
    agg["aeskeyfind_count"]      = len(agg["aeskeyfind_hits"])
    for bucket in ("bcrypt_rsa_blob", "cryptoapi_rsa_blob"):
        agg.update(rsa_blob_counts(bucket, agg[bucket + "_hits"]))
    agg["avaddon_session_count"] = len(agg["avaddon_session_hits"])
    agg["plaintext_key_blob_count"]  = len(agg["plaintext_key_blob_hits"])
    agg["chacha_state_count"]    = len(agg["chacha_state_hits"])
    agg["wanakiwi_prime_count"]  = len(agg["wanakiwi_prime_hits"])
    return agg
