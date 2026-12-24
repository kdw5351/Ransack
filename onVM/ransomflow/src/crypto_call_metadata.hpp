#pragma once

static bool EvpUpdate(const string &name) {
  return name == "EVP_EncryptUpdate" || name == "EVP_DecryptUpdate" || name == "EVP_CipherUpdate";
}

static bool SetsContext(const string &name) {
  return name == "AES_set_encrypt_key" || name == "AES_set_decrypt_key" ||
         name == "mbedtls_aes_setkey_enc" || name == "mbedtls_aes_setkey_dec" ||
         name == "RSA_generate_key_ex";
}

static bool StopsOperation(const string &name) {
  return name == "AES_stop_operation" || name == "AESNI_stop_operation" ||
         name == "ECB_stop_operation" || name == "CBC_stop_operation" || name == "CTR_stop_operation";
}

static int CallSuccess(const string &name, ADDRINT value) {
  const UINT32 status = static_cast<UINT32>(value);
  if (name == "RSA_private_encrypt" || name == "RSA_public_decrypt" ||
      name == "RSA_public_encrypt" || name == "RSA_private_decrypt")
    return (status & 0x80000000U) == 0;
  if (EvpUpdate(name) || name == "EVP_EncryptFinal_ex" || name == "EVP_DecryptFinal_ex" ||
      name == "EVP_CipherFinal_ex" || name == "EVP_CipherInit_ex") return status == 1;
  if (name == "crypto_aead_chacha20poly1305_ietf_encrypt") return status == 0;
  if (name == "RtlGenRandom" || name == "SystemFunction036") return (status & 255U) != 0;
  if (name == "EVP_RAND_generate" || name == "RAND_bytes" || name == "RAND_bytes_ex" || name == "RAND_priv_bytes" ||
      name == "RAND_priv_bytes_ex") return status == 1;
  if (name == "RSA_generate_key_ex") return status == 1;
  if (name == "RAND_pseudo_bytes") return status <= 1;
  if (SetsContext(name) || StopsOperation(name) ||
      name == "mbedtls_ctr_drbg_random" || name == "mbedtls_hmac_drbg_random" ||
      name == "mbedtls_entropy_func" || name == "mbedtls_aes_crypt_cbc" ||
      name == "mbedtls_aes_crypt_ecb" || name == "mbedtls_aes_crypt_ctr" ||
      name == "AES_start_operation" || name == "AESNI_start_operation" ||
      name == "ECB_start_operation" || name == "CBC_start_operation" || name == "CTR_start_operation" ||
      name == "ECB_encrypt" || name == "CBC_encrypt" || name == "CTR_encrypt" ||
      name == "ECB_decrypt" || name == "CBC_decrypt" || name == "CTR_decrypt") return status == 0;
  if (name.compare(0, 6, "BCrypt") == 0) {
    static const char *const calls[] = {
      "OpenAlgorithmProvider", "CloseAlgorithmProvider", "GetProperty", "SetProperty",
      "GenRandom", "GenerateKeyPair", "GenerateSymmetricKey", "FinalizeKeyPair",
      "DuplicateKey", "DestroyKey", "ImportKey", "ImportKeyPair", "ExportKey",
      "Encrypt", "Decrypt", "SignHash", "VerifySignature", "SecretAgreement",
      "CreateHash", "HashData", "DuplicateHash", "FinishHash", "DestroyHash",
      "DeriveKey", "DeriveKeyCapi", "DeriveKeyPBKDF2", "KeyDerivation"
    };
    for (const char *call : calls)
      if (!std::strcmp(name.c_str() + 6, call)) return (status & 0x80000000U) == 0;
  } else if (name.compare(0, 6, "NCrypt") == 0) {
    static const char *const calls[] = {
      "OpenStorageProvider", "CreatePersistedKey", "FinalizeKey", "ImportKey", "ExportKey",
      "Encrypt", "Decrypt", "SignHash", "VerifySignature", "SecretAgreement", "FreeObject"
    };
    for (const char *call : calls)
      if (!std::strcmp(name.c_str() + 6, call)) return status == 0;
  } else if (name.compare(0, 5, "Crypt") == 0 || name.compare(0, 2, "CP") == 0) {
    static const char *const calls[] = {
      "AcquireContextA", "AcquireContextW", "ReleaseContext", "CreateHash", "DuplicateHash",
      "DestroyHash", "HashData", "HashSessionKey", "GetHashParam", "SetHashParam",
      "GenRandom", "GenKey", "DeriveKey", "DestroyKey", "DuplicateKey", "GetKeyParam",
      "SetKeyParam", "ExportKey", "ImportKey", "Encrypt", "Decrypt", "EncryptMessage",
      "DecryptMessage", "SignHash", "SignHashA", "SignHashW", "VerifySignature",
      "VerifySignatureA", "VerifySignatureW", "HashCertificate", "BinaryToStringA",
      "BinaryToStringW", "StringToBinaryA", "StringToBinaryW", "ProtectData", "UnprotectData"
    };
    const char *suffix = name.c_str() + (name[1] == 'P' ? 2 : 5);
    for (const char *call : calls)
      if (!std::strcmp(suffix, call)) return status != 0;
  }
  return -1;
}

static bool ClosesHandle(const string &name) {
  return name == "CryptDestroyKey" || name == "CPDestroyKey" || name == "BCryptDestroyKey" ||
         name == "CryptDestroyHash" || name == "CPDestroyHash" || name == "BCryptDestroyHash" ||
         name == "CryptReleaseContext" || name == "BCryptCloseAlgorithmProvider" ||
         name == "NCryptFreeObject" || StopsOperation(name);
}

static const char *DigestName(ADDRINT ptr) {
  if (!ptr) return NULL;
  char id[9];
  for (size_t i = 0; i < sizeof(id); ++i) {
    unsigned short unit = 0;
    if (PIN_SafeCopy(&unit, (const VOID *)(ptr + i * 2), 2) != 2 || unit > 127) break;
    id[i] = static_cast<char>(unit >= 'a' && unit <= 'z' ? unit - 32 : unit);
    if (!unit) {
      static const char *const names[] = {
        "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
        "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"
      };
      for (const char *name : names) if (!std::strcmp(name, id)) return name;
      break;
    }
  }
  return NULL;
}

static bool ReadLength(ADDRINT ptr, ADDRINT &length) {
  UINT32 n = 0;
  if (!ptr || PIN_SafeCopy(&n, (const VOID *)ptr, sizeof(n)) != sizeof(n)) return false;
  length = n;
  return true;
}

static void PrepareLengths(PendingCall &c, const ADDRINT *args) {
  const string &name = c.rule->func;
  // Older catalogs describe the caller-owned AES context as a returned pointer.
  if (SetsContext(name) && c.handleOutPtr) {
    c.handleIn = c.handleOutPtr;
    c.handleOutPtr = 0;
  }
  if (name == "RAND_bytes" || name == "RAND_priv_bytes" || name == "RAND_pseudo_bytes") {
    c.outLen = static_cast<UINT32>(c.outLen);
    c.invalidLength = c.outLen > 0x7fffffffU;
  }
  if (EvpUpdate(name)) {
    c.lengthMode = EVP_LENGTH;
    c.resultPtr = args[2];
    c.outLen = 0;
    // An AEAD update with a null output can consume associated data.
    c.noDataOutput = args[1] == 0;
    c.inLen = static_cast<UINT32>(c.inLen);
    c.invalidLength = c.inLen > 0x7fffffffU;
    return;
  }
  if (name == "crypto_aead_chacha20poly1305_ietf_encrypt") {
    c.lengthMode = SODIUM_LENGTH;
    c.resultPtr = args[1];
    c.outLen = 0;
    if (sizeof(ADDRINT) == 4 && args[4]) c.invalidLength = true;
    return;
  }
  const bool enc = name == "CryptEncrypt" || name == "CPEncrypt";
  const bool dec = name == "CryptDecrypt" || name == "CPDecrypt";
  int result = -1;
  if (name == "BCryptEncrypt" || name == "BCryptDecrypt") result = 8;
  else if (name == "BCryptSignHash" || name == "NCryptSignHash" ||
           name == "NCryptEncrypt" || name == "NCryptDecrypt" || name == "NCryptExportKey") result = 6;
  else if (name == "BCryptExportKey" || name == "BCryptDeriveKey") result = 5;
  else if (name == "BCryptGetProperty" || name == "BCryptKeyDerivation") result = 4;
  const bool inOut = enc || dec || name == "CryptExportKey" || name == "CPExportKey" ||
      name == "CryptGetHashParam" || name == "CPGetHashParam" ||
      name == "CryptGetKeyParam" || name == "CPGetKeyParam" ||
      name == "CryptEncryptMessage" || name == "CryptDecryptMessage" ||
      name == "CryptSignHashA" || name == "CryptSignHashW" || name == "CPSignHash" ||
      name == "CryptHashCertificate" || name == "CryptBinaryToStringA" ||
      name == "CryptBinaryToStringW" || name == "CryptStringToBinaryA" || name == "CryptStringToBinaryW";
  if (name == "BCryptOpenAlgorithmProvider") c.digestAlgorithm = DigestName(args[1]);
  c.digestOutput = name == "BCryptFinishHash" || name == "CryptHashCertificate" ||
      (name == "CryptGetHashParam" && static_cast<UINT32>(args[1]) == 2) ||
      (name == "CPGetHashParam" && static_cast<UINT32>(args[2]) == 2); // HP_HASHVAL
  if (name == "BCryptSecretAgreement") c.handleOutPtr = args[2];
  if (sizeof(ADDRINT) == 4 && name == "BCryptDeriveKeyPBKDF2") {
    // The ULONGLONG iteration count occupies two x86 argument slots.
    c.outBuf = args[7];
    c.outLen = args[8];
  }
  if (name.compare(0, 6, "BCrypt") == 0 || name.compare(0, 6, "NCrypt") == 0 ||
      name.compare(0, 5, "Crypt") == 0 || name.compare(0, 2, "CP") == 0 ||
      name == "RtlGenRandom" || name == "SystemFunction036") {
    if (!inOut) c.outLen = static_cast<UINT32>(c.outLen);
    if (!enc && !dec) c.inLen = static_cast<UINT32>(c.inLen);
  }
  if (!inOut && result < 0) return;
  c.lengthMode = WITH_CAPACITY;
  c.resultPtr = inOut ? c.outLen : args[result];
  c.outLen = 0;
  c.sizeQuery = !c.outBuf && !dec;
  if (inOut) {
    ADDRINT n = 0;
    if (!c.sizeQuery && !ReadLength(c.resultPtr, n)) c.invalidLength = true;
    if (enc || dec) c.inLen = n;
    c.outCapacity = enc ? static_cast<UINT32>(args[name == "CPEncrypt" ? 7 : 6]) : n;
    if (enc && n > c.outCapacity) c.invalidLength = true;
  } else {
    c.outCapacity = static_cast<UINT32>(args[result - 1]);
  }
}

static bool CanCommit(PendingCall &c) {
  if (c.success == 0 || c.sizeQuery || c.noDataOutput || c.invalidLength) return false;
  if (c.lengthMode == SODIUM_LENGTH && c.resultPtr) {
    unsigned long long length = 0;
    c.invalidLength = PIN_SafeCopy(&length, (const VOID *)c.resultPtr, sizeof(length)) != sizeof(length) ||
                      length != static_cast<ADDRINT>(length);
    if (!c.invalidLength) c.outLen = static_cast<ADDRINT>(length);
  } else if (c.lengthMode == WITH_CAPACITY || c.lengthMode == EVP_LENGTH) {
    const ADDRINT maximum = c.lengthMode == EVP_LENGTH ? 0x7fffffffU : c.outCapacity;
    c.invalidLength = !ReadLength(c.resultPtr, c.outLen) || c.outLen > maximum;
  }
  if (c.invalidLength) {
    c.outLen = 0;
    return false;
  }
  if (c.rule->kind == CRYPTO_KIND_RAND && (!c.outBuf || !c.outLen)) {
    c.noDataOutput = true;
    return false;
  }
  if (c.nestedOutputLen != c.outLen) {
    c.outputSaved = false;
    c.randomSource = 0;
  }
  return true;
}

// For ordinary operations only a checked return count proves an overwrite.
// Other catalog entries may describe a capacity or a pointer to a length.
static ADDRINT ConfirmedOutputBytes(const PendingCall &c) {
  if (c.success != 1 || c.lengthMode != WITH_CAPACITY || !c.outBuf || !c.outLen ||
      c.sizeQuery || c.noDataOutput || c.invalidLength || c.outLen > c.outCapacity) return 0;
  const ADDRINT unit = c.rule->func == "CryptBinaryToStringW" ? 2 : 1;
  if (c.outLen > ~ADDRINT(0) / unit) return 0;
  return c.outLen * unit;
}

static bool CanLabelPlaintext(const string &name) {
  return name != "BCryptDecrypt" && name != "NCryptDecrypt" && name != "CryptDecrypt" &&
         name != "CPDecrypt" && name != "CryptDecryptMessage" && name != "EVP_DecryptUpdate" &&
         name != "EVP_CipherUpdate" && name != "RSA_private_decrypt" &&
         name.find("_decrypt") == string::npos && name.find("_open_") == string::npos;
}

// A CSP can execute the same operation on behalf of its enclosing CryptoAPI call.
static void NoteNestedSnapshot(PendingCall &outer, const PendingCall &inner) {
  if (outer.rule->kind != inner.rule->kind || outer.sizeQuery || outer.invalidLength) return;
  const string &a = outer.rule->func;
  const string &b = inner.rule->func;
  if (a != b && !(a.compare(0, 5, "Crypt") == 0 && b.compare(0, 2, "CP") == 0 &&
                  !std::strcmp(a.c_str() + 5, b.c_str() + 2)) &&
      !(a == "SystemFunction036" && b == "RtlGenRandom") &&
      !(a == "RtlGenRandom" && b == "SystemFunction036")) return;
  if (inner.inputSaved && outer.inBuf == inner.inBuf && outer.inLen == inner.inLen)
    outer.inputSaved = true;
  if ((inner.outputSaved || inner.randomSource) && outer.outBuf == inner.outBuf) {
    outer.outputSaved = inner.outputSaved;
    outer.randomSource = inner.randomSource;
    outer.nestedOutputLen = inner.outLen;
  }
}
