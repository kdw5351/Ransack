#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <list>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace KeyTrackingState {

struct Material {
  ADDRINT base;
  ADDRINT len;
  UINT32 tag;
  std::string sourceApi;
  std::string sourceKind;
  ADDRINT bornIp;
  std::list<ADDRINT>::iterator position;
};

enum ResultLength { FIXED_LENGTH, WITH_CAPACITY, EVP_LENGTH, SODIUM_LENGTH };

struct PendingCall {
  const CryptoApiRule *rule;
  THREADID thread;
  ADDRINT ip, callerReturnIp, inBuf, inLen, outBuf, outLen, handleIn, handleOutPtr;
  ADDRINT outCapacity, resultPtr, nestedOutputLen;
  UINT32 randomSource;
  ResultLength lengthMode;
  bool sizeQuery, noDataOutput, invalidLength, inputSaved, outputSaved, digestOutput;
  const char *digestAlgorithm;
  std::vector<unsigned char> before;
  int success;  // -1 when the return convention is unknown
};

#include "crypto_call_metadata.hpp"

struct TData { std::vector<PendingCall> pending; };

static PIN_LOCK gMaterialLock, gHandleLock, gTagLock, gResidueLock;
static volatile UINT32 gNextTag = 1;
static volatile UINT32 gKeyResidueSeq = 0;
static std::map<ADDRINT, Material> *gMaterials = NULL;
static std::map<ADDRINT, UINT32> *gHandleTags = NULL;
static UINT32 gKeyResidueSnaps = 0;
static TLS_KEY gTlsKey;

static const size_t kMaxMaterials = 65536;
static const size_t kMaxHandleTags = 65536;
static const size_t kMaxKeyResidueSnaps = 65536;
static std::list<ADDRINT> *gMaterialFifo = NULL;
static std::vector<ADDRINT> *gHandleFifo = NULL;
static const size_t kContentSnapBytes = 512;
static const size_t kMaxPlaintextSnap = 128;
static const size_t kMaxKeyWrapSnap = 8192;
static const size_t kMaxCiphertextSnap = 128;
static const size_t kMaxHashInputSnap = 64;
static UINT32 gPlaintextSnaps = 0, gKeyWrapSnaps = 0;
static UINT32 gCiphertextSnaps = 0, gHashInputSnaps = 0;

static UINT32 NewTag() {
  PIN_GetLock(&gTagLock, 1);
  UINT32 tag = gNextTag++;
  PIN_ReleaseLock(&gTagLock);
  return tag;
}

static void JsonlWrite(const std::string &line) { AppendChunkedLine(&gCryptoLog, line); }

static bool HasRoom(UINT32 &counter, size_t cap) {
  if (!KnobKeySnapshotBytes.Value()) return false;
  PIN_GetLock(&gResidueLock, 1);
  const bool room = counter < cap;
  PIN_ReleaseLock(&gResidueLock);
  return room;
}

static void CopyContent(std::vector<unsigned char> &bytes, ADDRINT buf, ADDRINT len) {
  if (!buf || !len) return;
  const size_t want = len < kContentSnapBytes ? len : kContentSnapBytes;
  bytes.resize(want);
  bytes.resize(PIN_SafeCopy(&bytes[0], (const VOID *)buf, want));
}

// Reserve both sides of a call together. Do file I/O outside the counter lock.
static UINT32 ReserveSnapshotLocked(UINT32 &counter, size_t cap) {
  if (counter >= cap) return 0;
  ++counter;
  return ++gKeyResidueSeq;
}

static bool WriteSnapshotRow(string &rows, UINT32 seq, UINT32 callId, const char *kind,
                             const PendingCall &call, UINT32 tag, ADDRINT buf, ADDRINT len,
                             const vector<unsigned char> &bytes) {
  if (!seq) return false;
  std::ostringstream row;
  row << "{\"ev\":\"key_residue\",\"seq\":" << seq
      << ",\"pid\":" << PIN_GetPid() << ",\"tid\":" << call.thread
      << ",\"session\":\"" << ::JsonEscape(KnobSession.Value()) << "\""
      << ",\"event_kind\":\"" << kind << "\",\"api\":\"" << ::JsonEscape(call.rule->func)
      << "\",\"tag\":" << tag << ",\"buf\":\"" << ::HexAddr(buf)
      << "\",\"reported_len\":" << len << ",\"snapshot_bytes\":" << bytes.size();
  if (callId) row << ",\"call_id\":" << callId;
  if (bytes.empty()) {
    row << ",\"snapshot_file\":null,\"reason\":\"safe_copy_zero\"}";
  } else {
    std::ostringstream path;
    path << gOutputDirectory << "\\crypto_" << seq << ".bin";
    if (!::WriteWholeBinaryFile(path.str(), &bytes[0], bytes.size())) return false;
    row << ",\"snapshot_file\":\"crypto_" << seq << ".bin\"}";
  }
  rows += row.str();
  rows += '\n';
  return !bytes.empty();
}

static bool WriteSnapshot(const char *kind, const PendingCall &call, UINT32 tag, ADDRINT buf,
                          ADDRINT len, const vector<unsigned char> &bytes,
                          UINT32 &counter, size_t cap) {
  PIN_GetLock(&gResidueLock, 1);
  const UINT32 seq = ReserveSnapshotLocked(counter, cap);
  PIN_ReleaseLock(&gResidueLock);
  string rows;
  const bool saved = WriteSnapshotRow(rows, seq, 0, kind, call, tag, buf, len, bytes);
  if (!rows.empty()) AppendChunkedLine(&gKeyResidueLog, rows);
  return saved;
}

static void DumpKeyBuffer(PendingCall &call, const char *kind, UINT32 tag, bool input) {
  bool &saved = input ? call.inputSaved : call.outputSaved;
  const ADDRINT buf = input ? call.inBuf : call.outBuf;
  const ADDRINT len = input ? call.inLen : call.outLen;
  if (saved || !buf || !KnobKeySnapshotBytes.Value() ||
      !HasRoom(gKeyResidueSnaps, kMaxKeyResidueSnaps)) return;
  std::vector<unsigned char> bytes(KnobKeySnapshotBytes.Value());
  bytes.resize(PIN_SafeCopy(&bytes[0], (const VOID *)buf, bytes.size()));
  saved = WriteSnapshot(kind, call, tag, buf, len, bytes,
                        gKeyResidueSnaps, kMaxKeyResidueSnaps);
}

static void DumpHashInput(PendingCall &call, UINT32 tag) {
  if (call.inputSaved || !HasRoom(gHashInputSnaps, kMaxHashInputSnap)) return;
  vector<unsigned char> bytes;
  CopyContent(bytes, call.inBuf, call.inLen);
  if (!bytes.empty())
    call.inputSaved = WriteSnapshot("hash_input", call, tag, call.inBuf, call.inLen,
                                    bytes, gHashInputSnaps, kMaxHashInputSnap);
}

static void DumpOperationSnapshots(PendingCall &call, UINT32 tag) {
  if (!KnobKeySnapshotBytes.Value()) return;
  vector<unsigned char> output;
  if (!call.outputSaved && HasRoom(gCiphertextSnaps, kMaxCiphertextSnap))
    CopyContent(output, call.outBuf, call.outLen);

  const bool shortInput = call.inLen <= 64;
  PIN_GetLock(&gResidueLock, 1);
  const UINT32 inSeq = call.inputSaved || call.before.empty() ? 0 :
      ReserveSnapshotLocked(shortInput ? gKeyWrapSnaps : gPlaintextSnaps,
                            shortInput ? kMaxKeyWrapSnap : kMaxPlaintextSnap);
  const UINT32 outSeq = output.empty() ? 0 : ReserveSnapshotLocked(gCiphertextSnaps, kMaxCiphertextSnap);
  PIN_ReleaseLock(&gResidueLock);

  // A one-sided record must not pair with the next call on this thread.
  const UINT32 callId = inSeq ? inSeq : outSeq;
  string rows;
  if (inSeq)
    call.inputSaved = WriteSnapshotRow(rows, inSeq, callId, "sink_plaintext", call, 0,
                                       call.inBuf, call.inLen, call.before);
  if (outSeq)
    call.outputSaved = WriteSnapshotRow(rows, outSeq, callId, "sink_ciphertext", call, tag,
                                        call.outBuf, call.outLen, output);
  if (!rows.empty()) AppendChunkedLine(&gKeyResidueLog, rows);
}

static void InsertMaterial(Material &m) {
  if (gMaterials->size() >= kMaxMaterials) {
    gMaterials->erase(gMaterialFifo->front());
    gMaterialFifo->pop_front();
  }
  gMaterialFifo->push_back(m.base);
  m.position = gMaterialFifo->end();
  --m.position;
  (*gMaterials)[m.base] = m;
}

// An untagged write passed here clears the overlapping provenance.
static void RegisterMaterial(ADDRINT base, ADDRINT len, UINT32 tag, const string &api, CryptoKind kind, ADDRINT ip) {
  if (!base || !len || len - 1 > ~ADDRINT(0) - base) return;
  const ADDRINT last = base + (len - 1);
  PIN_GetLock(&gMaterialLock, 1);
  auto it = gMaterials->lower_bound(base);
  if (it != gMaterials->begin()) {
    auto prev = it;
    --prev;
    if (base - prev->first < prev->second.len) it = prev;
  }
  Material left = {}, right = {};
  while (it != gMaterials->end() && it->first <= last) {
    const Material &old = it->second;
    const ADDRINT end = old.base + (old.len - 1);
    if (old.base < base) { left = old; left.len = base - old.base; }
    if (end > last) { right = old; right.base = last + 1; right.len = end - last; }
    gMaterialFifo->erase(old.position);
    gMaterials->erase(it++);
  }
  if (left.len) InsertMaterial(left);
  if (right.len) InsertMaterial(right);
  if (tag && len <= 0x10000000) {
    Material m = {};
    m.base = base; m.len = len; m.tag = tag;
    m.sourceApi = api; m.sourceKind = CryptoKindName(kind); m.bornIp = ip;
    InsertMaterial(m);
  }
  PIN_ReleaseLock(&gMaterialLock);
}

static UINT32 LookupMaterial(ADDRINT base, ADDRINT len, Material *out) {
  if (!base || !len || len - 1 > ~ADDRINT(0) - base) return 0;
  const ADDRINT last = base + (len - 1);
  PIN_GetLock(&gMaterialLock, 1);
  UINT32 found = 0;
  auto it = gMaterials->upper_bound(base);
  if (it != gMaterials->begin()) {
    --it;
    const Material &first = it->second;
    ADDRINT end = first.base + (first.len - 1);
    if (end >= base) {
      while (end < last && ++it != gMaterials->end() && it->first == end + 1 &&
             it->second.tag == first.tag)
        end = it->first + (it->second.len - 1);
      if (end >= last) {
        if (out) *out = first;
        found = first.tag;
      }
    }
  }
  PIN_ReleaseLock(&gMaterialLock);
  return found;
}

static UINT32 LookupHandle(ADDRINT handle) {
  if (handle == 0) return 0;
  UINT32 tag = 0;
  PIN_GetLock(&gHandleLock, 1);
  std::map<ADDRINT, UINT32>::iterator it = gHandleTags->find(handle);
  if (it != gHandleTags->end()) tag = it->second;
  PIN_ReleaseLock(&gHandleLock);
  return tag;
}

static void RegisterHandle(ADDRINT handle, UINT32 tag) {
  if (handle == 0) return;
  PIN_GetLock(&gHandleLock, 1);
  // Rebinding a handle must not enqueue it twice or cause premature eviction.
  bool isNew = (gHandleTags->find(handle) == gHandleTags->end());
  if (isNew && !tag) { PIN_ReleaseLock(&gHandleLock); return; }
  if (isNew && gHandleTags->size() >= kMaxHandleTags && gHandleFifo) {
    ADDRINT victim = gHandleFifo->front();
    gHandleFifo->erase(gHandleFifo->begin());
    gHandleTags->erase(victim);
  }
  (*gHandleTags)[handle] = tag;
  if (isNew && gHandleFifo) gHandleFifo->push_back(handle);
  PIN_ReleaseLock(&gHandleLock);
}

static TData *GetThreadState(THREADID tid) {
  TData *state = static_cast<TData *>(PIN_GetThreadData(gTlsKey, tid));
  if (!state) { state = new TData(); PIN_SetThreadData(gTlsKey, state, tid); }
  return state;
}

// Record the callee and return IP separately. Neither alone identifies a loop.
static void FinishApiEvent(std::ostringstream &oss, const PendingCall &call, THREADID tid) {
  oss << ",\"dll\":\"" << ::JsonEscape(call.rule->dll)
      << "\",\"ip\":\"" << ::HexAddr(call.ip) << "\",\"tid\":" << tid;
  if (call.callerReturnIp)
    oss << ",\"caller_return_ip\":\"" << ::HexAddr(call.callerReturnIp) << "\"";
  if (call.success >= 0)
    oss << ",\"success\":" << (call.success ? "true" : "false");
  if (call.lengthMode == WITH_CAPACITY) oss << ",\"out_capacity\":" << call.outCapacity;
  if (call.noDataOutput) oss << ",\"no_data_output\":true";
  if (call.invalidLength) oss << ",\"length_valid\":false";
  if (call.sizeQuery) oss << ",\"size_query\":true";
  if (call.success == 1 && call.digestAlgorithm)
    oss << ",\"digest_algorithm\":\"" << call.digestAlgorithm << "\"";
  if (call.success == 1 && call.handleIn && call.handleOutPtr)
    oss << ",\"parent_handle\":\"" << ::HexAddr(call.handleIn) << "\"";
  oss << "}";
  JsonlWrite(oss.str());
}

static void EmitSource(const PendingCall &call, UINT32 tag, ADDRINT buf, ADDRINT len, THREADID tid) {
  std::ostringstream oss;
  oss << "{\"ev\":\"src\",\"tag\":" << tag << ",\"api\":\"" << ::JsonEscape(call.rule->func)
      << "\",\"kind\":\"" << CryptoKindName(call.rule->kind) << "\",\"buf\":\"" << ::HexAddr(buf)
      << "\",\"len\":" << len;
  FinishApiEvent(oss, call, tid);
}

static void EmitDeriv(const PendingCall &call, UINT32 parent, UINT32 child, ADDRINT inBuf, ADDRINT inLen, ADDRINT outBuf, ADDRINT outLen, ADDRINT handle, THREADID tid) {
  std::ostringstream oss;
  oss << "{\"ev\":\"deriv\",\"parent\":" << parent << ",\"child\":" << child
      << ",\"api\":\"" << ::JsonEscape(call.rule->func) << "\",\"kind\":\"" << CryptoKindName(call.rule->kind)
      << "\",\"in_buf\":\"" << ::HexAddr(inBuf) << "\",\"in_len\":" << inLen
      << ",\"out_buf\":\"" << ::HexAddr(outBuf) << "\",\"out_len\":" << outLen
      << ",\"handle\":\"" << ::HexAddr(handle) << "\"";
  FinishApiEvent(oss, call, tid);
}

static void EmitSink(const PendingCall &call, UINT32 tag, ADDRINT inBuf, ADDRINT inLen, ADDRINT outBuf, ADDRINT outLen, ADDRINT handle, THREADID tid) {
  std::ostringstream oss;
  oss << "{\"ev\":\"sink\",\"tag\":" << tag << ",\"api\":\"" << ::JsonEscape(call.rule->func)
      << "\",\"kind\":\"" << CryptoKindName(call.rule->kind) << "\",\"in_buf\":\"" << ::HexAddr(inBuf)
      << "\",\"in_len\":" << inLen << ",\"out_buf\":\"" << ::HexAddr(outBuf)
      << "\",\"out_len\":" << outLen << ",\"handle\":\"" << ::HexAddr(handle)
      << "\"";
  FinishApiEvent(oss, call, tid);
}

// Calls that never return can leave stale frames. Bound the pending stack per thread.
static const size_t kMaxPendingPerThread = 32;

static VOID OnApiBefore(THREADID tid, const CryptoApiRule *rule, ADDRINT ip, ADDRINT callerReturnIp, ADDRINT a0, ADDRINT a1, ADDRINT a2, ADDRINT a3, ADDRINT a4, ADDRINT a5, ADDRINT a6, ADDRINT a7, ADDRINT a8, ADDRINT a9) {
  ADDRINT args[10] = {a0, a1, a2, a3, a4, a5, a6, a7, a8, a9};
  PendingCall c = {};
  c.thread = tid;
  c.rule = rule; c.ip = ip; c.callerReturnIp = callerReturnIp; c.success = -1;
  c.inBuf       = (rule->in_buf_arg     >= 0 && rule->in_buf_arg     < 10) ? args[rule->in_buf_arg]     : 0;
  c.inLen       = (rule->in_len_arg     >= 0 && rule->in_len_arg     < 10) ? args[rule->in_len_arg]     : 0;
  c.outBuf      = (rule->out_buf_arg    >= 0 && rule->out_buf_arg    < 10) ? args[rule->out_buf_arg]    : 0;
  c.outLen      = (rule->out_len_arg    >= 0 && rule->out_len_arg    < 10) ? args[rule->out_len_arg]    : 0;
  c.handleIn    = (rule->handle_in_arg  >= 0 && rule->handle_in_arg  < 10) ? args[rule->handle_in_arg]  : 0;
  c.handleOutPtr= (rule->handle_out_arg >= 0 && rule->handle_out_arg < 10) ? args[rule->handle_out_arg] : 0;
  if (rule->kind != CRYPTO_KIND_MEMCPY) PrepareLengths(c, args);
  if ((rule->kind == CRYPTO_KIND_SYM_ENC || rule->kind == CRYPTO_KIND_ASYM_ENC) &&
      !c.invalidLength && !c.sizeQuery && !c.noDataOutput && CanLabelPlaintext(rule->func) &&
      c.inBuf && c.inLen) {
    const bool room = c.inLen <= 64 ? HasRoom(gKeyWrapSnaps, kMaxKeyWrapSnap) :
                                      HasRoom(gPlaintextSnaps, kMaxPlaintextSnap);
    if (room) CopyContent(c.before, c.inBuf, c.inLen);
  }
  TData *st = GetThreadState(tid);
  while (st->pending.size() >= kMaxPendingPerThread) {
    st->pending.erase(st->pending.begin());   // drop oldest
  }
  st->pending.push_back(c);
}

static ADDRINT ReadReturnedHandle(ADDRINT ptr) {
  if (ptr == 0) return 0;
  ADDRINT raw = 0;
  if (PIN_SafeCopy(&raw, (const VOID *)ptr, sizeof(ADDRINT)) != sizeof(ADDRINT)) return 0;
  return raw;
}

// Commit events and snapshots only after checking the return status.
static VOID OnApiAfter(THREADID tid, const CryptoApiRule *expected, ADDRINT retval) {
  TData *state = GetThreadState(tid);
  // A nested non-returning function may leave a stale entry behind.
  size_t frame = state->pending.size();
  while (frame && state->pending[frame - 1].rule != expected) --frame;
  if (!frame) return;
  PendingCall c = state->pending[frame - 1];
  state->pending.resize(frame - 1);
  const CryptoApiRule *rule = c.rule;
  if (rule->kind != CRYPTO_KIND_MEMCPY) c.success = CallSuccess(rule->func, retval);
  if (!CanCommit(c)) {
    std::ostringstream event;
    event << "{\"ev\":\"api_status\",\"api\":\"" << ::JsonEscape(rule->func)
          << "\",\"kind\":\"" << CryptoKindName(rule->kind) << "\"";
    FinishApiEvent(event, c, tid);
    return;
  }
  const bool released = rule->func == "RSA_free" || rule->func == "EVP_PKEY_free";
  if (released || ClosesHandle(rule->func)) {
    if (released || c.success == 1) RegisterHandle(c.handleIn, 0);
    EmitDeriv(c, 0, 0, 0, 0, 0, 0, c.handleIn, tid);
    return;
  }
  UINT32 parentTag = 0;
  if (c.inBuf && c.inLen) parentTag = LookupMaterial(c.inBuf, c.inLen, NULL);
  if (parentTag == 0 && c.handleIn && !SetsContext(rule->func)) parentTag = LookupHandle(c.handleIn);

  const bool inPlace = rule->kind == CRYPTO_KIND_KEYGEN &&
                       (SetsContext(rule->func) || rule->func == "BCryptFinalizeKeyPair" ||
                        rule->func == "NCryptFinalizeKey");
  const ADDRINT newHandle = inPlace ? c.handleIn : ReadReturnedHandle(c.handleOutPtr);
  if (rule->func == "CBC_start_operation" || rule->func == "CTR_start_operation" ||
      rule->func == "ECB_start_operation") {
    // Mode parameters never establish key ancestry.
    const UINT32 parent = LookupHandle(c.handleIn);
    const UINT32 child = newHandle && c.success == 1 ? NewTag() : 0;
    if (child) RegisterHandle(newHandle, child);
    EmitDeriv(c, parent, child, 0, 0, 0, 0, newHandle, tid);
    return;
  }

  switch (rule->kind) {
  case CRYPTO_KIND_RAND: {
    UINT32 tag = NewTag();
    const UINT32 delegated = c.randomSource;
    c.randomSource = tag;
    RegisterMaterial(c.outBuf, c.outLen, tag, rule->func, rule->kind, c.ip);
    if (delegated) EmitDeriv(c, delegated, tag, 0, 0, c.outBuf, c.outLen, 0, tid);
    else EmitSource(c, tag, c.outBuf, c.outLen, tid);
    DumpKeyBuffer(c, "src_rand", tag, false);
    break;
  }
  case CRYPTO_KIND_KEYGEN: {
    UINT32 child = NewTag();
    if (newHandle) RegisterHandle(newHandle, child);
    if (c.outBuf && c.outLen) RegisterMaterial(c.outBuf, c.outLen, child, rule->func, rule->kind, c.ip);
    EmitDeriv(c, parentTag, child, c.inBuf, c.inLen, c.outBuf, c.outLen, newHandle, tid);
    DumpKeyBuffer(c, "deriv_keygen", child, false);
    DumpKeyBuffer(c, "deriv_keygen_input", child, true);
    break;
  }
  case CRYPTO_KIND_HASH: {
    const ADDRINT handle = rule->handle_out_arg >= 0 ? newHandle : c.handleIn;
    UINT32 child = NewTag();
    if (handle && rule->func != "CryptHashCertificate") RegisterHandle(handle, child);
    if (c.outBuf && c.outLen)
      RegisterMaterial(c.outBuf, c.outLen, c.digestOutput ? child : 0, rule->func, rule->kind, c.ip);
    EmitDeriv(c, parentTag, child, c.inBuf, c.inLen, c.outBuf, c.outLen, handle, tid);
    if (c.inLen > 0 && c.inLen <= kContentSnapBytes)
      DumpHashInput(c, child);
    break;
  }
  case CRYPTO_KIND_KDF: {
    UINT32 child = NewTag();
    const ADDRINT handle = rule->handle_out_arg >= 0 ? newHandle : c.handleIn;
    if (newHandle) RegisterHandle(newHandle, child);
    if (c.outBuf && c.outLen) RegisterMaterial(c.outBuf, c.outLen, child, rule->func, rule->kind, c.ip);
    EmitDeriv(c, parentTag, child, c.inBuf, c.inLen, c.outBuf, c.outLen, handle, tid);
    DumpKeyBuffer(c, "deriv_kdf", child, false);
    DumpKeyBuffer(c, "deriv_kdf_input", child, true);
    break;
  }
  case CRYPTO_KIND_KEY_IMPORT: {
    UINT32 child = NewTag();
    if (newHandle) RegisterHandle(newHandle, child);
    if (c.inBuf && c.inLen) RegisterMaterial(c.inBuf, c.inLen, child, rule->func, rule->kind, c.ip);
    EmitDeriv(c, parentTag, child, c.inBuf, c.inLen, 0, 0, newHandle, tid);
    DumpKeyBuffer(c, "deriv_key_import", child, true);
    break;
  }
  case CRYPTO_KIND_KEY_EXPORT: {
    UINT32 sourceTag = LookupHandle(c.handleIn);
    UINT32 child = NewTag();
    if (c.outBuf && c.outLen) RegisterMaterial(c.outBuf, c.outLen, child, rule->func, rule->kind, c.ip);
    EmitDeriv(c, sourceTag, child, 0, 0, c.outBuf, c.outLen, c.handleIn, tid);
    DumpKeyBuffer(c, "deriv_key_export", child, false);
    break;
  }
  case CRYPTO_KIND_SYM_ENC:
  case CRYPTO_KIND_ASYM_ENC: {
    // The input buffer contains a message, not an implicit key reference.
    UINT32 keyTag = LookupHandle(c.handleIn);
    if (keyTag == 0) keyTag = NewTag();
    EmitSink(c, keyTag, c.inBuf, c.inLen, c.outBuf, c.outLen, c.handleIn, tid);
    if (CanLabelPlaintext(rule->func)) DumpOperationSnapshots(c, keyTag);
    if (c.outBuf && c.outLen) {
      UINT32 child = NewTag();
      RegisterMaterial(c.outBuf, c.outLen, child, rule->func, rule->kind, c.ip);
      EmitDeriv(c, keyTag, child, c.inBuf, c.inLen, c.outBuf, c.outLen, c.handleIn, tid);
    }
    break;
  }
  case CRYPTO_KIND_MEMCPY: {
    if (c.outBuf && c.outLen)
      RegisterMaterial(c.outBuf, c.outLen, parentTag, rule->func, rule->kind, c.ip);
    break;
  }
  case CRYPTO_KIND_FILE_WRITE: {
    UINT32 sourceTag = LookupMaterial(c.inBuf, c.inLen, NULL);
    EmitSink(c, sourceTag, c.inBuf, c.inLen, 0, 0, c.handleIn, tid);
    break;
  }
  case CRYPTO_KIND_FILE_READ:
  case CRYPTO_KIND_FILE_OPEN:
  case CRYPTO_KIND_FILE_DELETE:
    EmitSink(c, 0, c.inBuf, c.inLen, 0, 0, c.handleIn, tid);
    break;
  case CRYPTO_KIND_NORMAL_OP: {
    const ADDRINT written = ConfirmedOutputBytes(c);
    if (written) RegisterMaterial(c.outBuf, written, 0, rule->func, rule->kind, c.ip);
    const bool producesHandle = rule->handle_out_arg >= 0 && c.success == 1;
    const bool duplicate = producesHandle && rule->func == "BCryptDuplicateKey";
    const UINT32 child = duplicate ? NewTag() : 0;
    if (producesHandle && newHandle) RegisterHandle(newHandle, child);
    EmitDeriv(c, duplicate ? parentTag : 0, child, c.inBuf, c.inLen, c.outBuf, c.outLen,
              producesHandle ? newHandle : c.handleIn, tid);
    break;
  }
  }
  if (c.inputSaved || c.outputSaved || c.randomSource)
    for (PendingCall &outer : state->pending) NoteNestedSnapshot(outer, c);
}

static bool InstallCryptoHook(IMG img, const CryptoApiRule *rule) {
  RTN rtn = RTN_FindByName(img, rule->func.c_str());
  if (!RTN_Valid(rtn)) return false;
  RTN_Open(rtn);
  RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)OnApiBefore, IARG_THREAD_ID, IARG_PTR, rule, IARG_INST_PTR, IARG_RETURN_IP,
                 IARG_FUNCARG_ENTRYPOINT_VALUE, 0, IARG_FUNCARG_ENTRYPOINT_VALUE, 1,
                 IARG_FUNCARG_ENTRYPOINT_VALUE, 2, IARG_FUNCARG_ENTRYPOINT_VALUE, 3,
                 IARG_FUNCARG_ENTRYPOINT_VALUE, 4, IARG_FUNCARG_ENTRYPOINT_VALUE, 5,
                 IARG_FUNCARG_ENTRYPOINT_VALUE, 6, IARG_FUNCARG_ENTRYPOINT_VALUE, 7,
                 IARG_FUNCARG_ENTRYPOINT_VALUE, 8, IARG_FUNCARG_ENTRYPOINT_VALUE, 9, IARG_END);
  RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)OnApiAfter, IARG_THREAD_ID, IARG_PTR, rule, IARG_FUNCRET_EXITPOINT_VALUE, IARG_END);
  RTN_Close(rtn);
  return true;
}

static void EmitImageEvent(IMG img, size_t ruleCount) {
  std::ostringstream oss;
  oss << "{\"ev\":\"img\",\"path\":\"" << ::JsonEscape(IMG_Name(img))
      << "\",\"low\":\"" << ::HexAddr(IMG_LowAddress(img))
      << "\",\"high\":\"" << ::HexAddr(IMG_HighAddress(img))
      << "\",\"rules\":" << ruleCount << "}";
  JsonlWrite(oss.str());
}

static void InstallImageHooks(IMG img, const string &baseLower, bool trackedImage) {
  if (!IMG_Valid(img) || !trackedImage) return;

  vector<const CryptoApiRule *> rules;
  CollectCryptoRulesForDll(baseLower, rules);
  if (rules.empty() && !IsCryptoRoleDll(baseLower)) return;

  EmitImageEvent(img, rules.size());

  size_t installed = 0;
  for (size_t i = 0; i < rules.size(); ++i) {
    if (InstallCryptoHook(img, rules[i])) ++installed;
  }

  if (KnobDebug.Value()) ::LogDebug("key", ::DebugLogBuilder("crypto image processed").Field("image", IMG_Name(img)).Field("rules", (UINT64)rules.size()).Field("installed", (UINT64)installed));
}

static VOID OnThreadStartHook(THREADID tid, CONTEXT *, INT32, VOID *) { PIN_SetThreadData(gTlsKey, new TData(), tid); }

static VOID OnThreadFiniHook(THREADID tid, const CONTEXT *, INT32, VOID *) {
  TData *state = static_cast<TData *>(PIN_GetThreadData(gTlsKey, tid));
  if (state) delete state;
  PIN_SetThreadData(gTlsKey, 0, tid);
}

static void Initialize() {
  PIN_InitLock(&gMaterialLock);
  PIN_InitLock(&gHandleLock);
  PIN_InitLock(&gTagLock);
  PIN_InitLock(&gResidueLock);

  gMaterials = new std::map<ADDRINT, Material>();
  gHandleTags = new std::map<ADDRINT, UINT32>();
  gMaterialFifo    = new std::list<ADDRINT>();
  gHandleFifo      = new std::vector<ADDRINT>();
  gHandleFifo->reserve(kMaxHandleTags + 16);
  gTlsKey = PIN_CreateThreadDataKey(0);

  std::ostringstream start;
  start << "{\"ev\":\"start\",\"pid\":" << PIN_GetPid() << ",\"session\":\"" << ::JsonEscape(KnobSession.Value()) << "\"}";
  JsonlWrite(start.str());

  PIN_AddThreadStartFunction(OnThreadStartHook, 0);
  PIN_AddThreadFiniFunction(OnThreadFiniHook, 0);
}

}

static void InitializeKeyTracking() { KeyTrackingState::Initialize(); }
static void InstallKeyTrackingImageHooks(IMG img, const string &baseLower, bool trackedImage) { KeyTrackingState::InstallImageHooks(img, baseLower, trackedImage); }
