"""Validation shared by key scoring and recovery predicates."""
from __future__ import annotations

import re

from ..common import algorithm_names
from .handle_lifetime import MODE_CONTEXTS, RNG_SETUP, has_effect

HOOKED_RNG = ("BCryptGenRandom", "SystemFunction036", "ProcessPrng",
              "CryptGenRandom", "RtlGenRandom", "CPGenRandom", "RAND_bytes",
              "RAND_priv_bytes", "RAND_pseudo_bytes", "RAND_bytes_ex", "RAND_priv_bytes_ex",
              "randombytes_buf", "randombytes_buf_deterministic", "mbedtls_entropy_func",
              "mbedtls_ctr_drbg_random", "mbedtls_hmac_drbg_random", "EVP_RAND_generate",
              "AutoSeededRandomPool", "BCryptGenRandom_BCRYPT_USE_SYSTEM_PREFERRED_RNG",
              "BN_priv_rand", "BN_priv_rand_range", "DES_random_key", "EVP_CIPHER_CTX_rand_key",
              "NonblockingRng", "OS_GenerateRandomBlock", "randombytes_random", "randombytes_uniform")

# A serialized import contains a header or wrapped material. Parsed key bytes
# enter the assessment separately after an observed use of the imported object.
SERIALIZED_IMPORTS = frozenset({"CryptImportKey", "CPImportKey", "BCryptImportKey",
                                "BCryptImportKeyPair", "NCryptImportKey"})
_NONKEY_APIS = MODE_CONTEXTS | RNG_SETUP | SERIALIZED_IMPORTS | frozenset(HOOKED_RNG)


def nonkey_observation(row):
    name = str(row.get("api") or "").rpartition("!")[2].lstrip("_").partition("@")[0]
    api = name.lower()
    return (not has_effect(row) or row.get("kind") in ("hash", "kdf", "rand", "rng")
            or row.get("ev") in ("lookup", "api_status", "subkey", "setup")
            or algorithm_names.subkey_symbol(name)
            or name in _NONKEY_APIS
            or any(x in api for x in ("finishhash", "gethashparam", "hashdata",
                                      "genrandom", "derivekey", "pbkdf", "hkdf")))


def candidate_value(bucket, row):
    """Accept complete byte observations only. Preserve the original row index."""
    if not isinstance(row, dict) or not has_effect(row):
        return None
    if bucket == "sym_keys" and (row.get("kind") not in ("keygen", "key_import")
                                 or nonkey_observation(row)):
        return None
    parsed = bucket.endswith("_hits")
    size = row.get("key_size" if parsed else "len")
    if bucket == "aeskeyfind_hits":
        size = {128: 16, 192: 24, 256: 32}.get(row.get("key_bits"))
    value = row.get("key_hex" if parsed else "hex")
    if (type(size) is not int or size <= 0 or not isinstance(value, str)
            or len(value) != size * 2 or not re.fullmatch(r"[0-9a-fA-F]+", value)):
        return None
    return value.lower()


def captured_values(summary, *, wrapped=False):
    buckets = ("sym_keys", "wrapped_session_keys") if wrapped else ("sym_keys",)
    return {value for bucket in buckets for row in summary.get(bucket) or ()
            if (value := candidate_value(bucket, row)) is not None}
