"""Event-ordered handle validity within one process and collector session."""
from __future__ import annotations

from itertools import chain, groupby
import re

_OBSERVED_ONLY = object()
KEY_USES = frozenset({"BCryptEncrypt", "BCryptDecrypt", "CryptEncrypt",
                      "CryptDecrypt", "CPEncrypt", "CPDecrypt"})
# A mode wraps an existing cipher object. Its IV/counter is not a new key.
MODE_CONTEXTS = frozenset({"ECB_start_operation", "CBC_start_operation", "CTR_start_operation"})
RNG_SETUP = frozenset({"RAND_seed", "RAND_add", "RAND_status", "mbedtls_ctr_drbg_seed"})
# A fallback for older collectors that omitted the kind, not a handle-binding rule.
SYMMETRIC_USES = KEY_USES | {
    "AES_encrypt", "AES_decrypt", "AES_ecb_encrypt", "AES_cbc_encrypt", "RC4",
    "EVP_EncryptUpdate", "EVP_DecryptUpdate", "EVP_CipherUpdate",
    "mbedtls_aes_crypt_ecb", "mbedtls_aes_crypt_cbc", "mbedtls_aes_crypt_ctr",
    "mbedtls_gcm_crypt_and_tag", "crypto_secretbox_easy", "crypto_secretbox_open_easy",
    "crypto_aead_chacha20poly1305_ietf_encrypt", "crypto_stream_chacha20_xor",
    "ECB_encrypt", "ECB_decrypt", "CBC_encrypt", "CBC_decrypt", "CTR_encrypt", "CTR_decrypt",
}
DESTROY = frozenset({"RSA_free", "EVP_PKEY_free", "AES_stop_operation",
                     "AESNI_stop_operation", "ECB_stop_operation", "CBC_stop_operation",
                     "CTR_stop_operation", "BCryptDestroyKey", "CryptDestroyKey", "CPDestroyKey",
                     "NCryptFreeObject", "BCryptDestroyHash", "CryptDestroyHash",
                     "CPDestroyHash", "BCryptCloseAlgorithmProvider", "CryptReleaseContext"})
PRODUCERS = frozenset({
    "BCryptGenerateSymmetricKey", "BCryptGenerateKeyPair", "BCryptImportKey",
    "BCryptImportKeyPair", "BCryptDuplicateKey", "CryptGenKey", "CryptDeriveKey",
    "CryptImportKey", "CryptDuplicateKey", "CPGenKey", "CPDeriveKey",
    "CPImportKey", "CPDuplicateKey", "BCryptCreateHash", "CryptCreateHash",
    "CPCreateHash", "BCryptDuplicateHash", "BCryptOpenAlgorithmProvider", "CryptAcquireContextW",
    "CryptAcquireContextA", "NCryptOpenStorageProvider", "NCryptImportKey",
    "NCryptCreatePersistedKey", "BCryptSecretAgreement", "NCryptSecretAgreement",
    "CryptDuplicateHash", "CPDuplicateHash",
}) | MODE_CONTEXTS


def api_basename(api: str) -> str:
    return api.rpartition("!")[2].lstrip("_").partition("@")[0]


def _positive_count(value):
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    return value if type(value) is int and value > 0 else 0


def no_random_output(row):
    """Explicitly empty legacy RNG rows do not establish a buffer origin."""
    if row.get("ev") not in ("src", "deriv"):
        return False
    if row.get("kind") not in ("rand", "rng") and (row.get("kind") or row["ev"] != "src"):
        return False
    buf, length = (("buf", "len") if row["ev"] == "src" else ("out_buf", "out_len"))
    return ((length in row and not _positive_count(row[length]))
            or (buf in row and not handle(row[buf])))


def size_query(row):
    if row.get("size_query") is True:
        return True
    if api_basename(row.get("api") or "") not in ("BCryptEncrypt", "BCryptDecrypt", "CryptEncrypt", "CPEncrypt"):
        return False
    # A missing field in an old trace differs from an explicitly null output.
    out = row.get("out_buf")
    return out == 0 or (isinstance(out, str) and re.fullmatch(r"(?:0[xX])?0+", out) is not None)


def has_effect(row):
    """Unknown legacy status is usable unless other fields contradict it."""
    return (row.get("success") in (None, True) and row.get("length_valid") in (None, True)
            and row.get("ev") != "api_status" and row.get("no_data_output") is not True
            and not size_query(row) and not no_random_output(row))


def scoped_rows(events):
    """Number all rows, including failed events and starts, before filtering."""
    context, index = {}, 0
    for row in events or ():
        if row.get("ev") == "start" or "pid" in row or "session" in row:
            fields = {k: str(row[k]) for k in ("session", "pid") if row.get(k) is not None}
            if row.get("ev") == "start" or any(k in context and context[k] != value
                                               for k, value in fields.items()):
                context = {}
                index += 1
            context.update(fields)
        yield index, context, row


def scoped_sessions(events):
    """Ignore failed operations and split on explicit process/session boundaries."""
    usable = (item for item in scoped_rows(events)
              if item[2].get("ev") not in ("start", "lookup", "signature") and has_effect(item[2]))
    for _, group in groupby(usable, key=lambda x: x[0]):
        _, scope, first = next(group)
        yield scope, chain((first,), (row for _, _, row in group))


def sessions(events):
    for _, rows in scoped_sessions(events):
        yield rows


def compatible_origin(snapshot, producer, scope):
    """An omitted field is unknown. Explicit identity conflicts forbid a join."""
    if not has_effect(snapshot) or not has_effect(producer):
        return False
    if "snapshot_bytes" in snapshot:
        size = _positive_count(snapshot["snapshot_bytes"])
        required = _positive_count(snapshot.get("reported_len"))
        if not size or ("reported_len" in snapshot and (not required or size < required)):
            return False
    if snapshot.get("buf") is not None and producer.get("in_buf") is not None:
        address = handle(snapshot["buf"])
        if not address or address != handle(producer["in_buf"]):
            return False
    return all(snapshot.get(k) is None or source.get(k) is None
               or str(snapshot[k]) == str(source[k])
               for k, source in (("session", scope), ("pid", scope),
                                 ("tid", producer), ("call_id", producer)))


def unique_origin(snapshot, producers):
    """Return one compatible producer or decline an ambiguous numeric tag."""
    matched = None
    for scope, producer, payload in producers:
        if compatible_origin(snapshot, producer, scope):
            if matched is not None:
                return None
            matched = payload
    return matched


def handle(value):
    """None = not reported, zero = explicitly unusable, positive = Pin handle."""
    if value is None or value == "":
        return None
    if isinstance(value, str) and re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", value):
        value = int(value, 16)
    if type(value) is int and 0 < value < 0xffffffffffffffff and value != 0xffffffff:
        return value
    return 0


class Lifetime:
    """One live owner per handle. Retire earlier owners even across threads."""
    def __init__(self):
        self.owners = {}
        self.handles = {}
        self.retired = set()
        self.closed = set()

    def _drop(self, tag):
        previous = self.handles.pop(tag, None)
        if previous and self.owners.get(previous, (None,))[0] == tag:
            del self.owners[previous]
        if tag:
            self.retired.add(tag)

    def update(self, row, child, tag):
        api = (row.get("api") or "").rpartition("!")[2].lstrip("_").partition("@")[0]
        if api in DESTROY:
            key = handle(row.get("handle"))
            if key:
                self.closed.add(key)
            if key and key in self.owners:
                self._drop(self.owners[key][0])
            elif tag and (not key or self.handles.get(tag) in (None, key)):
                self._drop(tag)
            return
        if (row.get("ev") != "deriv" or
                (api not in PRODUCERS and row.get("kind") not in ("keygen", "key_import"))):
            return
        key = handle(row.get("handle"))
        if key and key in self.owners:
            self._drop(self.owners[key][0])
        if child > 0:
            self._drop(child)
            self.retired.discard(child)
            self.handles[child] = key
            if key:
                self.closed.discard(key)
                self.owners[key] = child, row.get("tid")
        elif key:
            self.closed.add(key)

    def agrees(self, row, tag, *, require_handle=False):
        key = handle(row.get("handle"))
        origin = self.handles.get(tag)
        if tag in self.retired or key in self.closed or key == 0 or origin == 0:
            return False
        if key is None:
            return not require_handle
        if origin is None:
            # A missing producer handle can be constrained by the first explicit use.
            if require_handle or key in self.owners:
                return False
            if tag in self.handles:
                self.handles[tag] = key
                self.owners[key] = tag, _OBSERVED_ONLY
            return True
        return key == origin and self.owners.get(key, (None,))[0] == tag

    def inferred_parent(self, row):
        """Only a prior owner in the same thread can fill an absent link."""
        owner = self.owners.get(handle(row.get("handle")))
        tid = row.get("tid")
        return owner[0] if owner and type(tid) is int and tid >= 0 and owner[1] == tid else None
