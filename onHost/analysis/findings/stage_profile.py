"""Build the legacy 5-stage narrative from the new minimal feed.

    Stage 1: Initialisation       (crypto provider DLLs loaded + open APIs)
    Stage 2: Key generation       (rand / keygen / kdf APIs)
    Stage 3: File traversal loops (hot loops + which loops did IO/crypto)
    Stage 4: Cipher API activity  (direction and return status where known)
    Stage 5: Cleanup / shred      (handle_io + dir_io delete groups)

The legacy `behavior_profiler.profile()` consumed `crypto_chain.jsonl` —
a much richer event stream than the new PinTool emits. We do the best
the new feed allows and flag the missing pieces in `coverage`.
"""
from __future__ import annotations

from ..key_flow.crypto_summary import (
    _basename,
    _normalized,
    evidence_apis,
    rng_activity,
    verified_digest_names,
)
from ..loaders import snapshot_status

CRYPTO_PROVIDER_DLLS = {
    "bcrypt.dll", "bcryptprimitives.dll", "ncrypt.dll", "advapi32.dll",
    "crypt32.dll", "cryptbase.dll", "cryptsp.dll", "rsaenh.dll",
    "libcrypto-3.dll", "libssl-3.dll",
    "libcrypto-3-x64.dll", "libssl-3-x64.dll",
    "mbedtls.dll", "libsodium.dll",
}

KEYGEN_KINDS  = {"keygen"}
KDF_KINDS     = {"kdf"}
SYM_KINDS     = {"sym_enc"}
ASYM_KINDS    = {"asym_enc"}

# Direction flags for mixed-mode helpers such as AES_cbc_encrypt are absent.
_SYM_ENCRYPT = frozenset({
    "BCryptEncrypt", "CryptEncrypt", "CPEncrypt", "CryptEncryptMessage",
    "CryptProtectData", "EVP_EncryptUpdate", "EVP_EncryptFinal_ex",
    "AES_encrypt", "ECB_encrypt", "CBC_encrypt", "CTR_encrypt",
    "mbedtls_ccm_encrypt_and_tag", "mbedtls_chachapoly_encrypt_and_tag",
    "crypto_secretbox_easy", "crypto_secretbox_detached", "crypto_box_easy",
    "crypto_secretbox_xchacha20poly1305_easy", "crypto_box_seal",
    "crypto_aead_chacha20poly1305_ietf_encrypt", "crypto_aead_aes256gcm_encrypt",
    "crypto_aead_xchacha20poly1305_ietf_encrypt",
})
_ENCRYPT = _SYM_ENCRYPT | frozenset({
    "NCryptEncrypt", "EVP_PKEY_encrypt", "RSA_public_encrypt", "mbedtls_pk_encrypt",
    "mbedtls_rsa_pkcs1_encrypt", "mbedtls_rsa_rsaes_oaep_encrypt",
})
_SYM_DECRYPT = frozenset({
    "BCryptDecrypt", "CryptDecrypt", "CPDecrypt", "CryptDecryptMessage",
    "CryptUnprotectData", "EVP_DecryptUpdate", "EVP_DecryptFinal_ex",
    "AES_decrypt", "ECB_decrypt", "CBC_decrypt", "CTR_decrypt",
    "mbedtls_gcm_auth_decrypt", "mbedtls_chachapoly_auth_decrypt",
    "crypto_secretbox_open_easy", "crypto_box_open_easy", "crypto_box_seal_open",
    "crypto_aead_chacha20poly1305_ietf_decrypt", "crypto_aead_aes256gcm_decrypt",
    "crypto_aead_xchacha20poly1305_ietf_decrypt",
})
_DECRYPT = _SYM_DECRYPT | frozenset({
    "NCryptDecrypt", "EVP_PKEY_decrypt", "RSA_private_decrypt", "mbedtls_pk_decrypt",
    "mbedtls_rsa_pkcs1_decrypt", "mbedtls_rsa_rsaes_oaep_decrypt",
})


def build(bundle: dict, loop_labels: dict, io_summary: dict,
           crypto_summary: dict) -> dict:
    dlls = bundle.get("dlls") or []
    crypto_dlls_loaded = sorted({
        name for d in dlls if (name := (d.get("base_name") or "").lower())
        and (d.get("crypto") if isinstance(d.get("crypto"), bool)
             else name in CRYPTO_PROVIDER_DLLS)
    })

    by_kind = crypto_summary.get("by_kind") or {}
    by_api  = crypto_summary.get("by_api")  or {}

    # The summary buckets omit the mapping from calls to event kinds.
    api_to_kind = _api_to_kind(bundle.get("crypto_events") or [])
    rng = rng_activity(crypto_summary)
    rng_apis = sorted(rng["by_api"])
    keygen_apis = sorted({a for a, k in api_to_kind.items() if k in KEYGEN_KINDS})
    kdf_apis    = sorted({a for a, k in api_to_kind.items() if k in KDF_KINDS})
    sym_apis    = sorted({a for a, k in api_to_kind.items() if k in SYM_KINDS})
    asym_apis   = sorted({a for a, k in api_to_kind.items() if k in ASYM_KINDS})

    cipher_api = crypto_summary.get("cipher_api_calls")
    if cipher_api is None:
        cipher_api = by_api
    symmetric = crypto_summary.get("symmetric_api_calls")
    if symmetric is None:
        symmetric = cipher_api
    encrypt = count_encrypt_calls(cipher_api)
    sym_encrypt = count_symmetric_encrypt_calls(symmetric)
    decrypt = _count_any(cipher_api, _DECRYPT)
    sym_total = by_kind.get("sym_enc", 0)
    asym_total = by_kind.get("asym_enc", 0)
    if not by_kind:
        # Recover only known directions from legacy per-name summaries.
        sym_total = sym_encrypt + _count_any(symmetric, _SYM_DECRYPT)
        asym_total = encrypt + decrypt - sym_total
    total = sym_total + asym_total
    outcomes = crypto_summary.get("cipher_return_status") or {}
    succeeded = outcomes.get("succeeded", 0)
    failed = outcomes.get("failed", 0)

    loops = bundle.get("loops") or {}
    usable = {lid for lid, lp in loops.items() if snapshot_status(lp) == "valid"}
    crypto_label_loops = []
    io_loops          = []
    crypto_call_loops = []
    for lid, cls in loop_labels.items():
        if lid in loops and lid not in usable:
            continue
        if any(rule.get("label", "").startswith("crypto.")
               for rule in (cls, *cls.get("verified_rules", ()))):
            crypto_label_loops.append(lid)
        if io_summary.get("per_loop", {}).get(lid, {}).get("total", 0) > 0:
            io_loops.append(lid)
        if crypto_summary.get("per_loop", {}).get(lid, {}).get("crypto_calls", 0) > 0:
            crypto_call_loops.append(lid)

    by_api_io = io_summary.get("by_api") or {}
    deletes = _count_any(by_api_io, ("DeleteFile", "DeleteFileA", "DeleteFileW",
                                     "DeleteFile2", "NtDeleteFile"))
    moves = _count_any(by_api_io, ("MoveFile", "MoveFileA", "MoveFileW", "MoveFileExA",
                                  "MoveFileExW", "MoveFileWithProgressA", "MoveFileWithProgressW",
                                  "ReplaceFile", "ReplaceFileA", "ReplaceFileW"))
    writes = _count_any(by_api_io, ("WriteFile", "WriteFileEx", "WriteFileGather",
                                   "NtWriteFile", "NtWriteFileGather"))
    reads = _count_any(by_api_io, ("ReadFile", "ReadFileEx", "ReadFileScatter",
                                  "NtReadFile", "NtReadFileScatter"))
    opens = _count_any(by_api_io, ("CreateFile", "CreateFileA", "CreateFileW", "CreateFile2",
                                  "CreateFile3", "NtCreateFile", "NtOpenFile", "OpenFile",
                                  "ReOpenFile"))

    profile = {
        "stage1_init": {
            "crypto_dlls_loaded": crypto_dlls_loaded,
            "dll_count":          bundle.get("dll_count", len(dlls)),
            "dll_source":         bundle.get("dll_source", "unspecified"),
        },
        "stage2_keygen": {
            "rng_apis":     rng_apis,
            "keygen_apis":  keygen_apis,
            "kdf_apis":     kdf_apis,
            "hash_apis":    sorted(a for a, k in api_to_kind.items() if k == "hash"),
            "key_import_apis": sorted(a for a, k in api_to_kind.items() if k == "key_import"),
            "hash_calls":   by_kind.get("hash", 0),
            "key_import_calls": by_kind.get("key_import", 0),
            "rng_calls":    rng["attempts"],
            "rng_output_calls": rng["output_calls"],
            **{f"rng_{k}": rng[k] for k in ("failed_calls", "unobserved_calls", "invalid_length_calls")
               if k in rng and not rng.get("legacy_counts")},
            "keygen_calls": sum(by_kind.get(k, 0) for k in KEYGEN_KINDS),
            "kdf_calls":    sum(by_kind.get(k, 0) for k in KDF_KINDS),
        },
        "stage3_loops": {
            "total_hot_loops":      len(usable),
            "excluded_snapshots":   len(loops) - len(usable),
            "crypto_label_loops":   sorted(crypto_label_loops),
            "io_loops":             sorted(io_loops),
            "crypto_call_loops":    sorted(crypto_call_loops),
        },
        "stage4_encrypt": {
            "sym_apis":  sym_apis,
            "asym_apis": asym_apis,
            "sym_calls":  sym_total,
            "asym_calls": asym_total,
            "key_export_calls": by_kind.get("key_export", 0),
            "normal_op_calls": by_kind.get("normal_op", 0),
            "memop_calls": by_kind.get("memcpy", 0),
            "encrypt_calls": encrypt,
            "sym_encrypt_calls": sym_encrypt,
            "decrypt_calls": decrypt,
            "unknown_direction_calls": total - encrypt - decrypt,
            "succeeded_calls": succeeded,
            "failed_calls": failed,
            "size_queries": outcomes.get("size_query", 0),
            "invalid_lengths": outcomes.get("invalid_length", 0),
            "no_data_outputs": outcomes.get("no_data_output", 0),
            "unknown_success_calls": total - sum(outcomes.get(k, 0) for k in (
                "succeeded", "failed", "size_query", "invalid_length", "no_data_output")),
        },
        "stage5_fileops": {
            "opens":   opens,
            "reads":   reads,
            "writes":  writes,
            "deletes": deletes,
            "moves":   moves,
            "groups":  io_summary.get("by_group", {}),
        },
        "algorithms_detected_via_apis": sorted(
            set(_algorithms_via_apis(evidence_apis(crypto_summary))) | verified_digest_names(crypto_summary)),
        "coverage": _coverage_notes(crypto_summary, io_summary, bundle.get("crypto_events") or [], bundle),
    }
    return profile


def _api_to_kind(crypto_events: list[dict]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in crypto_events:
        ev = _normalized(raw)
        a = _basename(ev.get("api") or "")
        k = ev.get("kind")
        if a and k and a not in out:
            out[a] = k
    return out


def _count_any(d: dict, names) -> int:
    """Match exact API basenames, including module-qualified names."""
    return sum(v for k, v in (d or {}).items()
               if isinstance(k, str) and type(v) is int and v > 0 and _basename(k) in names)


def count_encrypt_calls(by_api: dict) -> int:
    """Count direction-specific cipher attempts, including failed calls."""
    return _count_any(by_api, _ENCRYPT)


def count_symmetric_encrypt_calls(by_api: dict) -> int:
    """Count symmetric encryption attempts from current or legacy API totals."""
    return _count_any(by_api, _SYM_ENCRYPT)


def _algorithms_via_apis(by_api: dict) -> list[str]:
    from ..key_flow.crypto_summary import algorithms_detected
    return algorithms_detected(by_api)


def _coverage_notes(crypto_summary: dict, io_summary: dict, crypto_events: list[dict], bundle=None) -> dict:
    """Surface the bits the new feed cannot resolve so the report can
    flag them up-front (and so future PinTool changes are scoped)."""
    notes = []
    for name, state in sorted(((bundle or {}).get("stream_limits") or {}).items()):
        if state.get("partial"):
            notes.append(f"partial_stream:{name}")
        elif state.get("limit_reached"):
            notes.append(f"stream_limit_reached:{name}")
    if not crypto_summary.get("by_kind") and not crypto_summary.get("by_api"):
        notes.append("no_crypto_events")
    only_memop = set(crypto_summary.get("by_kind") or {}) == {"memcpy"}
    if only_memop and crypto_summary.get("by_kind"):
        notes.append("crypto_feed_is_memop_only")
    if not io_summary.get("by_group"):
        notes.append("no_io_events")
    missing = ["buffer_bytes", "io_file_paths"]
    if not (bundle and (bundle.get("images") or bundle.get("dlls"))):
        missing.append("image_module_map")
    if not any(ev.get("ev") == "deriv" and "parent" in ev and ev.get("child")
               for ev in crypto_events):
        missing.insert(1, "key_derivation_tags")
    return {"notes": notes, "missing_for_full_analysis": missing}


def render_text(P: dict) -> str:
    lines = []
    lines.append("RANSOMWARE BEHAVIOR PROFILE (Ransack)")
    lines.append("=" * 60)
    lines.append("")
    lines.append("Algorithms detected via APIs: "
                 + ", ".join(P.get("algorithms_detected_via_apis") or ["(none)"]))
    lines.append("")
    s1 = P["stage1_init"]
    lines.append(f"[Stage 1] Init - crypto provider DLLs loaded: "
                 f"{s1['crypto_dlls_loaded'] or '(none)'} "
                 f"(total dlls={s1['dll_count']})")
    s2 = P["stage2_keygen"]
    lines.append(f"[Stage 2] Keygen - rng_apis={s2['rng_apis']} "
                 f"keygen_apis={s2['keygen_apis']} kdf_apis={s2['kdf_apis']}")
    lines.append(f"            rng_attempts={s2['rng_calls']} "
                 f"rng_output_calls={s2.get('rng_output_calls', 'unknown')} "
                 f"rng_failed={s2.get('rng_failed_calls', 'unknown')} "
                 f"rng_output_unobserved={s2.get('rng_unobserved_calls', 'unknown')} "
                 f"rng_invalid_length={s2.get('rng_invalid_length_calls', 'unknown')} "
                 f"keygen={s2['keygen_calls']} kdf={s2['kdf_calls']}")
    if "hash_calls" in s2:
        lines.append(f"            hash={s2['hash_calls']} import={s2['key_import_calls']}")
    s3 = P["stage3_loops"]
    lines.append(f"[Stage 3] Loops - total={s3['total_hot_loops']} "
                 f"crypto-label={len(s3['crypto_label_loops'])} "
                 f"with-io={len(s3['io_loops'])} "
                 f"with-crypto-call={len(s3['crypto_call_loops'])}")
    s4 = P["stage4_encrypt"]
    lines.append(f"[Stage 4] Cipher API calls - sym_apis={s4['sym_apis']} "
                 f"(calls={s4['sym_calls']}) "
                 f"asym_apis={s4['asym_apis']} (calls={s4['asym_calls']})")
    if "encrypt_calls" in s4:
        lines.append(f"            encrypt_attempts={s4['encrypt_calls']} "
                     f"sym_encrypt_attempts={s4.get('sym_encrypt_calls', 'unknown')} "
                     f"decrypt_attempts={s4['decrypt_calls']} "
                     f"unknown_direction={s4['unknown_direction_calls']} "
                     f"success={s4['succeeded_calls']} failure={s4['failed_calls']} "
                     f"size_query={s4.get('size_queries', 0)} invalid_length={s4.get('invalid_lengths', 0)} "
                     f"no_data_output={s4.get('no_data_outputs', 0)} "
                     f"unknown_status={s4['unknown_success_calls']}")
    lines.append(f"            memop_calls={s4['memop_calls']}")
    s5 = P["stage5_fileops"]
    lines.append(f"[Stage 5] Fileops - opens={s5['opens']} reads={s5['reads']} "
                 f"writes={s5['writes']} deletes={s5['deletes']} moves={s5['moves']}")
    lines.append(f"            io_groups={s5['groups']}")
    lines.append("")
    cov = P.get("coverage", {})
    if cov.get("notes"):
        lines.append("[Coverage] " + ", ".join(cov["notes"]))
    if cov.get("missing_for_full_analysis"):
        lines.append("[Coverage] missing: "
                     + ", ".join(cov["missing_for_full_analysis"]))
    return "\n".join(lines)
