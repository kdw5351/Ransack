static const size_t kLoopBufferFlushThreshold = 4096;
static const size_t kMaxLoopRegionDumpBytes = 4 * 1024 * 1024;

static void AppendLoopRowToCsv(UINT32 tid, UINT32 rankGlobal, ADDRINT startAddr, ADDRINT endAddr, UINT64 bodyLen, UINT64 iterCount, double score, const string &func, const string &img, UINT64 memR, UINT64 memW, UINT64 stackR, UINT64 stackW, UINT64 xorCnt, UINT64 addsubCnt, UINT64 shlshrCnt, UINT64 mulCnt) {
  std::ostringstream oss;
  oss << "EXT_CSV:" << tid << "," << rankGlobal << ",0," << std::hex
      << startAddr << "," << endAddr << std::dec << "," << bodyLen << ","
      << iterCount << "," << (long long)score << "," << EscapeCsv(func) << ","
      << EscapeCsv(img) << "," << memR << "," << memW << "," << stackR << ","
      << stackW << "," << xorCnt << "," << addsubCnt << "," << shlshrCnt << "," << mulCnt << "\n";
  WriteGlobalTrace(oss.str());
}

static OpClass ClassifyOpClass(const string &opcLower) {
  if (opcLower == "xor" || opcLower == "pxor" || opcLower == "vpxor") return OP_XOR;
  if (opcLower == "add" || opcLower == "sub" || opcLower == "adc" || opcLower == "sbb" || opcLower == "inc" || opcLower == "dec") return OP_ADDSUB;
  if (opcLower == "shl" || opcLower == "sal" || opcLower == "shr" || opcLower == "sar" || opcLower == "rol" || opcLower == "ror") return OP_SHLSHR;
  if (opcLower == "mul" || opcLower == "imul" || opcLower == "fmul") return OP_MUL;
  return OP_NONE;
}

static string ResolveOpcodeLower(const string &assembly) {
  std::istringstream iss(assembly);
  string opc;
  iss >> opc;
  return ToLowerStr(opc);
}

static void ResolveInstructionContext(INS ins, ADDRINT address, const string &fallbackImgName, ADDRINT fallbackImgLow, StaticMeta *meta) {
  string funcName;
  RTN rtn = INS_Rtn(ins);
  if (!RTN_Valid(rtn)) rtn = RTN_FindByAddress(address);

  if (RTN_Valid(rtn)) {
    string rawName = RTN_Name(rtn);
    string undecorated = PIN_UndecorateSymbolName(rawName, UNDECORATION_NAME_ONLY);
    funcName = undecorated.empty() ? rawName : undecorated;
  } else if (!fallbackImgName.empty() && fallbackImgLow != 0) {
    std::ostringstream oss;
    oss << fallbackImgName << "+0x" << std::hex << (address - fallbackImgLow);
    funcName = oss.str();
  } else {
    std::ostringstream oss;
    oss << "func_0x" << std::hex << address;
    funcName = oss.str();
  }

  meta->funcName = funcName.empty() ? "Unknown_Func" : funcName;
}

static void DescribeMemoryOperand(INS ins, StaticMeta *meta) {
  meta->isStackMem = false;
  if (!INS_IsMemoryRead(ins) && !INS_IsMemoryWrite(ins)) return;

  REG base = INS_MemoryBaseReg(ins);
  REG index = INS_MemoryIndexReg(ins);
  UINT32 scale = INS_MemoryScale(ins);
  ADDRINT displacement = INS_MemoryDisplacement(ins);

  if (base == RANSACK_STACK_PTR_REG || base == RANSACK_FRAME_PTR_REG || index == RANSACK_STACK_PTR_REG || index == RANSACK_FRAME_PTR_REG) meta->isStackMem = true;

  std::ostringstream oss;
  oss << (REG_valid(base) ? REG_StringShort(base) : "") << "|"
      << (REG_valid(index) ? REG_StringShort(index) : "") << "|" << scale << "|" << displacement;
  meta->memMeta = oss.str();
}

// Metadata belongs to one image load. Pin retains the pointers in translated traces.
static set<UINT64> unloadedLoopImages;
static vector<StaticMeta *> retiredLoopSites;

static UINT64 LoopImageId(IMG image) {
  return IMG_Valid(image) ? static_cast<UINT64>(IMG_Id(image)) + 1 : 0;
}

static VOID OnLoopImageUnload(IMG image, VOID *) {
  const UINT64 id = LoopImageId(image);
  if (!id) return;
  PIN_GetLock(&gMetaLock, 1);
  unloadedLoopImages.insert(id);
  PIN_ReleaseLock(&gMetaLock);
}

struct LoopImage {
  UINT64 id;
  ADDRINT base;
  bool main;
  string name;

  explicit LoopImage(IMG img)
      : id(LoopImageId(img)), base(id ? IMG_LowAddress(img) : 0),
        main(id && IMG_IsMainExecutable(img)), name(id ? IMG_Name(img) : "") {}
};

static bool SameInstruction(const StaticMeta *site, UINT64 id, ADDRINT next,
                            const unsigned char *bytes, UINT32 size) {
  return site && site->image == id && site->next_address == next && bytes &&
         site->encoded == size && !memcmp(site->encoding, bytes, size);
}

static StaticMeta *GetOrCreateMeta(INS ins, ADDRINT address, const LoopImage &image,
                                   const unsigned char *bytes) {
  const ADDRINT next = INS_NextAddress(ins);
  const UINT32 size = INS_Size(ins);
  unsigned char fallback[15];
  if (!size || size > sizeof(fallback)) bytes = NULL;
  else if (!bytes && PIN_SafeCopy(fallback, reinterpret_cast<const VOID *>(address), size) == size)
    bytes = fallback;
  PIN_GetLock(&gMetaLock, 1);
  auto found = gMeta->find(address);
  StaticMeta *previous = found != gMeta->end() ? found->second : NULL;
  if (SameInstruction(previous, image.id, next, bytes, size)) {
    PIN_ReleaseLock(&gMetaLock);
    return previous;
  }
  PIN_ReleaseLock(&gMetaLock);

  StaticMeta *meta = new StaticMeta();
  meta->image = image.id;
  meta->mainImage = image.main;
  if (bytes) {
    meta->encoded = size;
    memcpy(meta->encoding, bytes, size);
  }
  meta->addr = address;
  meta->next_address = next;
  meta->addr32 = (UINT32)address;
  meta->addrStr = HexAddr(address, false, true);
  meta->assembly = KnobDebug.Value() ? INS_Disassemble(ins) : "disasm_disabled";
  meta->opcLower = ResolveOpcodeLower(meta->assembly);
  meta->opClass = KnobDebug.Value() ? ClassifyOpClass(meta->opcLower) : OP_NONE;
  meta->imgName = image.name.empty() ? "Unmapped/Shellcode" : image.name;

  ResolveInstructionContext(ins, address, image.name, image.base, meta);
  DescribeMemoryOperand(ins, meta);

  PIN_GetLock(&gMetaLock, 1);
  found = gMeta->find(address);
  previous = found != gMeta->end() ? found->second : NULL;
  if (SameInstruction(previous, image.id, next, bytes, size)) {
    PIN_ReleaseLock(&gMetaLock);
    delete meta;
    return previous;
  }
  if (previous) {
    meta->revision = previous->revision + 1;
    previous->retired.store(true);
    retiredLoopSites.push_back(previous);
  }
  (*gMeta)[address] = meta;
  if (KnobDebug.Value()) {
    std::ostringstream oss;
    oss << "EXT_META:" << std::hex << meta->addr << "," << EscapeCsv(meta->funcName) << "," << EscapeCsv(meta->imgName) << "," << EscapeCsv(meta->assembly) << ",";
    if (!meta->memMeta.empty()) oss << EscapeCsv(meta->memMeta);
    oss << "\n";
    WriteGlobalTrace(oss.str());
  }
  PIN_ReleaseLock(&gMetaLock);
  return meta;
}

static bool MatchesHeader(const LoopKey &key, const StaticMeta *header) {
  return header && header->image == key.image && header->addr == key.header &&
         header->revision == key.headerRevision && !header->retired.load();
}

// A branch can first be observed before Pin has translated its target.
static UINT32 HeaderRevision(const StaticMeta *edge, ADDRINT target) {
  const StaticMeta *header = edge->cachedHeader.load();
  if (!header || header->addr != target || header->retired.load()) {
    PIN_GetLock(&gMetaLock, 1);
    auto it = gMeta->find(target);
    header = it == gMeta->end() ? NULL : it->second;
    edge->cachedHeader.store(header);
    PIN_ReleaseLock(&gMetaLock);
  }
  if (!header) return 0;
  return header->revision + (header->image != edge->image ? 1 : 0);
}

static const StaticMeta *CurrentLoopHeader(const LoopKey &key, const StaticMeta **edge = NULL) {
  PIN_GetLock(&gMetaLock, 1);
  auto h = gMeta->find(key.header), b = gMeta->find(key.backedge);
  const bool valid = h != gMeta->end() && b != gMeta->end() &&
      MatchesHeader(key, h->second) && b->second->image == key.image &&
      b->second->revision == key.edgeRevision && b->second->next_address == key.loop_end &&
      !unloadedLoopImages.count(key.image);
  const StaticMeta *header = valid ? h->second : NULL;
  if (edge) *edge = valid ? b->second : NULL;
  PIN_ReleaseLock(&gMetaLock);
  return header;
}

static void WriteLoopEnter(TData *td, UINT32 tid, const LoopKey &key, UINT32 rank, ADDRINT parent, UINT32 depth) {
  UINT32 globalSeq = 0;
  map<LoopKey, LoopAgg>::iterator it = td->loops.find(key);
  if (it != td->loops.end()) globalSeq = it->second.globalSeq;

  std::ostringstream oss;
  oss << "LOOP_ENTER," << tid << "," << std::hex << key.header << "," << key.backedge
      << "," << std::dec << rank << "," << globalSeq << "," << std::hex
      << parent << "," << std::dec << depth << "\n";
  BufferedWriteText(td, oss.str());
}

static void ResetCaptureStats(CaptureState &c) {
  c.capIns = 0; c.body_len = 0;
  c.memR = 0; c.memW = 0; c.stackR = 0; c.stackW = 0;
  c.xorCnt = 0; c.addsubCnt = 0; c.shlshrCnt = 0; c.mulCnt = 0;
  c.targets.clear();
  c.reg_accum = 0;
  c.func.clear(); c.img.clear();
}

static inline void AccumulateOp(const StaticMeta *meta, CaptureState &capture) {
  if (!meta) return;
  if (meta->opClass == OP_XOR) capture.xorCnt++;
  else if (meta->opClass == OP_ADDSUB) capture.addsubCnt++;
  else if (meta->opClass == OP_SHLSHR) capture.shlshrCnt++;
  else if (meta->opClass == OP_MUL) capture.mulCnt++;
}

static void PopLoopHeader(TData *td, ADDRINT header) {
  if (td->loopStack.empty()) return;
  if (td->loopStack.back() == header) { td->loopStack.pop_back(); return; }
  for (size_t i = td->loopStack.size(); i > 0; --i) {
    if (td->loopStack[i - 1] == header) { td->loopStack.resize(i - 1); return; }
  }
}

static void WriteLoopFinish(TData *td, const LoopKey &key, LoopAgg &agg, UINT64 iterCount) {
  if (agg.finishWritten) return;
  std::ostringstream oss;
  oss << "LOOP_FINISH," << td->os_tid << "," << std::hex << key.header << "," << key.backedge << "," << std::dec << iterCount << "\n";
  BufferedWriteText(td, oss.str());
  agg.finishWritten = true;
}

static void WriteLoopSummary(TData *td, const LoopKey &key, LoopAgg &agg) {
  if (agg.summaryWritten) return;
  double score = (double)agg.body_len * (double)agg.iters;
  AppendLoopRowToCsv(td->os_tid, agg.globalSeq, key.header, key.backedge, agg.body_len, agg.iters, score, agg.func, agg.img, agg.memR, agg.memW, agg.stackR, agg.stackW, agg.xorCnt, agg.addsubCnt, agg.shlshrCnt, agg.mulCnt);
  agg.summaryWritten = true;
}

static void TryDumpLoopRegion(TData *td, const CaptureState &capture, UINT32 captureId) {
  if (!KnobDebug.Value()) return;
  MEMORY_BASIC_INFORMATION mbi;
  const ADDRINT headerAddr = capture.key.header;
  size_t mbiSize = VirtualQuery((const void *)headerAddr, &mbi, sizeof(mbi));
  // win_const.h supplies SDK constants for -nostdinc builds.
  if (mbiSize == 0 || mbi.State != MEM_COMMIT || (mbi.Protect & RANSOMFLOW_PAGE_EXEC_MASK) == 0) return;
  if (mbi.Protect & RANSOMFLOW_PAGE_REJECT_MASK) return;

  std::ostringstream name;
  name << "loop_region_" << captureId << "_" << std::hex << headerAddr << ".bin";
  const string binPath = JoinPath(gOutputDirectory, name.str());
  const size_t dumpSize = mbi.RegionSize < kMaxLoopRegionDumpBytes ? mbi.RegionSize : kMaxLoopRegionDumpBytes;

  struct RegionBinHeader {
    unsigned int magic;
    unsigned long long headerIp, backedgeIp, regionBase, regionSize;
  };

  RegionBinHeader header = {};
  header.magic = 0x524C4F50u;
  header.headerIp = (unsigned long long)headerAddr;
  header.backedgeIp = (unsigned long long)capture.key.backedge;
  header.regionBase = (unsigned long long)(ADDRINT)mbi.BaseAddress;
  header.regionSize = (unsigned long long)dumpSize;
  vector<unsigned char> data(sizeof(header) + dumpSize);
  memcpy(&data[0], &header, sizeof(header));
  if (PIN_SafeCopy(&data[sizeof(header)], mbi.BaseAddress, dumpSize) != dumpSize) return;
  if (!WriteWholeBinaryFile(binPath, &data[0], data.size())) return;

  std::ostringstream oss;
  oss << "REGION_DUMP," << td->os_tid << "," << std::hex << headerAddr
      << ",base=" << (ADDRINT)mbi.BaseAddress << ",size=" << std::dec
      << dumpSize << ",file=" << binPath << "\n";
  BufferedWriteText(td, oss.str());
}

// Hold only the threshold-time code for loops blocked by an active recording.
// Normal captures retain priority on every thread until process finalization.
static const size_t kPendingLoopBytes = 8 * 1024 * 1024;
static const size_t kPendingLoopCount = 2048;
static map<LoopKey, PendingLoopSnapshot> pendingLoops;
static size_t pendingBytes = 0;

// Under gCaptureLock, a reservation alone is not a successful snapshot.
static bool SnapshotCommittedLocked(const LoopKey &key) {
  const auto id = gCapturedLoopIds->find(key);
  return id != gCapturedLoopIds->end() && gLoopCaptureSummaries->count(id->second);
}

static bool CopyLoopSnapshot(const LoopKey &key, const StaticMeta *header, PendingLoopSnapshot &snapshot) {
  const size_t length = static_cast<size_t>(key.loop_end - key.header);
  snapshot.bytes.resize(length);
  const size_t copied = PIN_SafeCopy(snapshot.bytes.data(), reinterpret_cast<const VOID *>(key.header), length);
  snapshot.bytes.resize(copied);
  const StaticMeta *edge = NULL;
  if (CurrentLoopHeader(key, &edge) != header) return false;
  if (copied == length) {
    // The memory may have changed since translation, even before reinstrumentation.
    const size_t offset = static_cast<size_t>(key.backedge - key.header);
    if (header->encoded && (header->encoded > length ||
        memcmp(header->encoding, snapshot.bytes.data(), header->encoded))) return false;
    if (edge->encoded && (edge->encoded != length - offset ||
        memcmp(edge->encoding, snapshot.bytes.data() + offset, edge->encoded))) return false;
  }
  snapshot.image = header->imgName;
  snapshot.function = header->funcName;
  return true;
}

static bool EligibleLoop(const LoopKey &key, const StaticMeta *header) {
  return header && key.header < key.backedge && key.backedge < key.loop_end &&
         ShouldCaptureLoopSnapshotImage(header->imgName, header->mainImage);
}

static void SaveOverlap(TData *td, const LoopKey &key, UINT64 iteration) {
  if (td->capturedCount >= KnobTop.Value()) return;
  const StaticMeta *header = CurrentLoopHeader(key);
  if (!EligibleLoop(key, header)) return;
  const size_t length = (size_t)(key.loop_end - key.header);
  if (length > kPendingLoopBytes || header->imgName.size() > 32768 || header->funcName.size() > 32768) return;
  const size_t cost = length + header->imgName.size() + header->funcName.size();
  PIN_GetLock(&gCaptureLock, 1);
  const bool room = pendingLoops.size() < kPendingLoopCount && cost <= kPendingLoopBytes - pendingBytes &&
                    !pendingLoops.count(key) && !SnapshotCommittedLocked(key);
  if (room) pendingBytes += cost;
  PIN_ReleaseLock(&gCaptureLock);
  if (!room) return;

  PendingLoopSnapshot snapshot;
  const bool copied = CopyLoopSnapshot(key, header, snapshot) && snapshot.bytes.size() == length;
  snapshot.pin_tid = td->tid;
  snapshot.os_tid = td->os_tid;
  snapshot.iteration = iteration;
  snapshot.cost = cost;
  PIN_GetLock(&gCaptureLock, 1);
  if (copied && pendingLoops.size() < kPendingLoopCount && !pendingLoops.count(key) &&
      !SnapshotCommittedLocked(key)) {
    pendingLoops.emplace(key, std::move(snapshot));
    td->hasPendingLoops = true;
  } else {
    pendingBytes -= cost;
  }
  PIN_ReleaseLock(&gCaptureLock);
}

static void AccountForOverlaps(TData *td) {
  if (!td->hasPendingLoops) return;
  PIN_GetLock(&gCaptureLock, 1);
  for (auto it = pendingLoops.begin(); it != pendingLoops.end();) {
    PendingLoopSnapshot &s = it->second;
    if (s.ready || s.pin_tid != td->tid || s.os_tid != td->os_tid) {
      ++it;
    } else if (td->capturedCount < KnobTop.Value()) {
      s.ready = true;
      ++td->capturedCount;
      ++it;
    } else {
      pendingBytes -= s.cost;
      it = pendingLoops.erase(it);
    }
  }
  PIN_ReleaseLock(&gCaptureLock);
}

static void PublishOverlaps() {
  if (gActiveLoopThreads.load()) return;
  for (const auto &item : pendingLoops) {
    const PendingLoopSnapshot &s = item.second;
    if (!s.ready) continue;
    bool owner = false;
    const UINT32 id = ReserveCaptureId(item.first, &owner, true);
    if (!owner) continue;
    ThreadState ts;
    ts.os_tid = s.os_tid;
    ts.pin_tid = s.pin_tid;
    ThreadLoopState ls;
    ls.iterations = ls.capture_iteration = s.iteration;
    ls.end_reason = "overlap_snapshot_only";
    const bool saved = CaptureLoopArtifacts(id, &ts, item.first, ls, s);
    PIN_GetLock(&gCaptureLock, 1);
    if (saved) {
      LoopCaptureSummary &summary = (*gLoopCaptureSummaries)[id];
      summary.key = item.first;
      summary.capture_thread_id = s.os_tid;
      summary.capture_pin_thread_id = s.pin_tid;
      summary.capture_iteration = s.iteration;
    } else {
      gCapturedLoopIds->erase(item.first);
    }
    PIN_ReleaseLock(&gCaptureLock);
  }
  pendingLoops.clear();
  pendingBytes = 0;
}

static void RecordLoopCaptureSummary(UINT32 captureId, TData *td, const LoopKey &key, const LoopAgg &agg) {
  PIN_GetLock(&gCaptureLock, 1);
  LoopCaptureSummary &s = (*gLoopCaptureSummaries)[captureId];
  s.key = key;
  s.capture_thread_id = (UINT32)td->os_tid;
  s.capture_pin_thread_id = (UINT32)td->tid;
  s.capture_iteration = agg.iters;
  auto pending = pendingLoops.find(key);
  if (pending != pendingLoops.end()) {
    pendingBytes -= pending->second.cost;
    pendingLoops.erase(pending);
  }
  PIN_ReleaseLock(&gCaptureLock);
}

static void CommitLoopSnapshot(TData *td, LoopAgg &agg, const char *reason) {
  CaptureState &capture = td->cap;
  const LoopKey &key = capture.key;
  const StaticMeta *header = CurrentLoopHeader(key);
  if (!EligibleLoop(key, header)) return;

  PIN_GetLock(&gCaptureLock, 1);
  const bool committed = SnapshotCommittedLocked(key);
  PIN_ReleaseLock(&gCaptureLock);
  if (committed) return;

  // Copy before reserving. A failed read must not consume another thread's last chance.
  PendingLoopSnapshot snapshot;
  if (!CopyLoopSnapshot(key, header, snapshot)) return;
  const bool complete = snapshot.bytes.size() == key.loop_end - key.header;
  bool owner = false;
  const UINT32 id = ReserveCaptureId(key, &owner, complete);
  if (!owner) return;

  ThreadState ts;
  ts.pin_tid = (THREADID)td->tid;
  ts.os_tid = (UINT32)td->os_tid;
  ThreadLoopState ls;
  ls.end_reason = reason;
  ls.iterations = ls.capture_iteration = agg.iters;
  ls.observed_targets.swap(capture.targets);
  if (CaptureLoopArtifacts(id, &ts, key, ls, snapshot)) {
    ++td->capturedCount;
    RecordLoopCaptureSummary(id, td, key, agg);
    TryDumpLoopRegion(td, capture, id);
    return;
  }
  if (complete) {
    PIN_GetLock(&gCaptureLock, 1);
    gCapturedLoopIds->erase(key);
    PIN_ReleaseLock(&gCaptureLock);
  }
  agg.captured = agg.retryUsed;
  agg.retryUsed = true;
}

static void StopAndCommitCapture(TData *td, const char *reason) {
  CaptureState &capture = td->cap;
  if (!capture.recording) return;

  FlushBuffer(td);
  capture.recording = false;

  map<LoopKey, LoopAgg>::iterator it = td->loops.find(capture.key);
  if (it != td->loops.end()) {
    LoopAgg &agg = it->second;
    agg.captured = true;
    agg.body_len = capture.body_len;
    agg.memR = capture.memR; agg.memW = capture.memW;
    agg.stackR = capture.stackR; agg.stackW = capture.stackW;
    agg.xorCnt = capture.xorCnt; agg.addsubCnt = capture.addsubCnt;
    agg.shlshrCnt = capture.shlshrCnt; agg.mulCnt = capture.mulCnt;
    agg.func = capture.func; agg.img = capture.img;
    if (!gTracePath.empty()) agg.tracePath = gTracePath;

    WriteLoopFinish(td, capture.key, agg, agg.iters);
    CommitLoopSnapshot(td, agg, reason);

    if (KnobDebug.Value()) LogDebug("loop", DebugLogBuilder("capture completed").Field("os_tid", (UINT64)td->os_tid).Field("rank", (UINT64)capture.rank_thread).Hex("header", capture.key.header).Hex("backedge", capture.key.backedge).Field("reason", reason).Field("body_len", agg.body_len).Field("iters", agg.iters));
  }

  PopLoopHeader(td, capture.key.header);
  capture.armed = false;
  capture.key.header = 0;
  capture.key.backedge = 0;
}

static void ArmBestCandidateIfIdle(TData *td) {
  CaptureState &capture = td->cap;
  if (capture.recording || td->capturedCount >= KnobTop.Value() || !capture.candValid) return;

  map<LoopKey, LoopAgg>::iterator it = td->loops.find(capture.candKey);
  if (it == td->loops.end() || it->second.captured) { capture.candValid = false; capture.candIters = 0; return; }

  capture.key = capture.candKey;
  capture.armed = true;
  // A later eligible edge can replace an armed candidate whose header never returns.
  capture.candValid = false;
  capture.candIters = 0;
}

static void StartCaptureAtHeader(TData *td, const StaticMeta *headerMeta) {
  CaptureState &capture = td->cap;
  if (!capture.armed || capture.recording || td->capturedCount >= KnobTop.Value()) return;

  // Rank attempts independently from the per-thread snapshot budget.
  ++capture.rank_thread;
  ResetCaptureStats(capture);
  td->loopBuf.clear();

  capture.capMaxIns = (UINT64)KnobCapMaxIns.Value();
  capture.recording = true;
  capture.func = headerMeta ? headerMeta->funcName : "";
  capture.img = headerMeta ? headerMeta->imgName : "";

  ADDRINT parent = td->loopStack.empty() ? 0 : td->loopStack.back();
  UINT32 depth = (UINT32)td->loopStack.size();
  WriteLoopEnter(td, td->os_tid, capture.key, capture.rank_thread, parent, depth);
  td->loopStack.push_back(capture.key.header);

  if (KnobDebug.Value()) LogDebug("loop", DebugLogBuilder("capture armed").Field("os_tid", (UINT64)td->os_tid).Field("rank", (UINT64)capture.rank_thread).Hex("header", capture.key.header).Hex("backedge", capture.key.backedge));

  capture.armed = false;
}

static UINT32 AssignLoopGlobalSeq(const LoopKey &key) {
  UINT32 seq = 0;
  PIN_GetLock(&gFirstSeenLock, 1);
  LoopTotals &totals = (*gLoopFirstSeen)[key];
  if (!totals.sequence) totals.sequence = ++gGlobalLoopSeq;
  seq = totals.sequence;
  PIN_ReleaseLock(&gFirstSeenLock);
  return seq;
}

static void UpdateCandidate(TData *td, const LoopKey &key, const LoopAgg &agg) {
  CaptureState &capture = td->cap;
  UINT64 threshold = KnobLoopTriggerIters.Value() == 0 ? 1 : (UINT64)KnobLoopTriggerIters.Value();
  if (agg.captured || agg.iters < threshold) return;
  if (capture.recording && agg.iters == threshold) SaveOverlap(td, key, agg.iters);
  if (!capture.recording || !capture.candValid || agg.iters > capture.candIters) {
    capture.candValid = true;
    capture.candKey = key;
    capture.candIters = agg.iters;
  }
}

static VOID OnTakenBranch(THREADID tid, const StaticMeta *edge, ADDRINT target) {
  const ADDRINT ip = edge->addr;
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || target >= ip || edge->next_address <= ip || edge->retired.load()) return;
  if (ip - target > KnobMaxBackedgeDist.Value()) return;

  LoopKey key;
  key.header = target;
  key.backedge = ip;
  key.loop_end = edge->next_address;
  key.image = edge->image;
  key.edgeRevision = edge->revision;
  key.headerRevision = HeaderRevision(edge, target);

  if (!td->loopStack.empty() && target != td->loopStack.back()) {
    for (size_t i = 0; i < td->loopStack.size(); ++i) {
      if (td->loopStack[i] == target) { td->loopStack.resize(i + 1); break; }
    }
  }

  LoopAgg &agg = td->loops[key];
  if (agg.globalSeq == 0) agg.globalSeq = AssignLoopGlobalSeq(key);
  agg.iters++;

  if (td->cap.recording && td->cap.key == key) {
    StopAndCommitCapture(td, "iteration_end");
    ArmBestCandidateIfIdle(td);
    return;
  }

  UpdateCandidate(td, key, agg);
  if (!td->cap.recording && td->cap.candValid) ArmBestCandidateIfIdle(td);
}

// Keep transfers from sites inside the loop. Mark conflicting targets as ambiguous.
static VOID ObserveTransfer(THREADID tid, const StaticMeta *siteMeta, ADDRINT target, UINT32 isCall) {
  const ADDRINT ip = siteMeta->addr;
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || !td->cap.recording || td->cap.key.image != siteMeta->image || ip < td->cap.key.header || ip > td->cap.key.backedge) return;
  ControlFlowObservation &site = td->cap.targets[ip];
  if (!site.seen) {
    site.seen = true;
    site.is_call = isCall != 0;
    site.instruction_index = (UINT32)td->cap.capIns + 1;
    site.target = target;
  } else if (site.target != target || site.is_call != (isCall != 0)) {
    site.multiple_targets = true;
  }
}

static VOID OnRet(THREADID tid, ADDRINT sp) {
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  // A callee returns below the stack pointer observed at the loop header.
  if (td && td->cap.recording && sp >= td->cap.headerSp)
    StopAndCommitCapture(td, "ret_instruction");
}

static VOID LogChildLoop(THREADID tid, ADDRINT headerAddr) {
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || !td->cap.recording || td->cap.key.header == headerAddr) return;

  char buf[128];
  char *p = buf;
  const char prefix[] = "EXT_CHILD_LOOP,";
  for (size_t i = 0; prefix[i]; ++i) *p++ = prefix[i];
  FastHexAddr(p, headerAddr);
  *p++ = '\n';
  *p = 0;

  td->loopBuf.append(buf, p - buf);
  if (td->loopBuf.size() > kLoopBufferFlushThreshold) FlushBuffer(td);
}

static VOID CapIf(THREADID tid, const StaticMeta *sm, ADDRINT sp);
static void CapRecordNoMem(THREADID tid, const StaticMeta *sm, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS);
static void CapRecordMemR(THREADID tid, const StaticMeta *sm, ADDRINT ea, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS);
static void CapRecordMemW(THREADID tid, const StaticMeta *sm, ADDRINT ea, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS);

static void RecordCapturedInstruction(TData *td, const StaticMeta *sm, char recordType, bool hasMemoryEa, ADDRINT memoryEa, bool countRead, bool countWrite, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS) {
  CaptureState &capture = td->cap;

  char buf[768];
  char *p = buf;
  *p++ = recordType; *p++ = ',';
  FastHexAddr(p, sm->addr); *p++ = ',';
  if (hasMemoryEa) FastHexAddr(p, memoryEa);
  else *p++ = '0';
  *p++ = ','; FastHexAddr(p, eax);
  *p++ = ','; FastHexAddr(p, ebx);
  *p++ = ','; FastHexAddr(p, ecx);
  *p++ = ','; FastHexAddr(p, edx);
  *p++ = ','; FastHexAddr(p, esi);
  *p++ = ','; FastHexAddr(p, edi);
  *p++ = ','; FastHexAddr(p, esp);
  *p++ = ','; FastHexAddr(p, ebp);
  RANSACK_APPEND_EXTRA_REGS(p);
  *p++ = '\n'; *p = 0;

  td->loopBuf.append(buf, p - buf);
  if (td->loopBuf.size() > kLoopBufferFlushThreshold) FlushBuffer(td);

  capture.body_len++;
  if (countRead)  { capture.memR++; if (sm->isStackMem) capture.stackR++; }
  if (countWrite) { capture.memW++; if (sm->isStackMem) capture.stackW++; }
  AccumulateOp(sm, capture);

  capture.capIns++;
  if (capture.capIns >= capture.capMaxIns) StopAndCommitCapture(td, "cap_max_ins");
}

static VOID OnTrace(TRACE trace, VOID *) {
  vector<unsigned char> code;
  for (BBL bbl = TRACE_BblHead(trace); BBL_Valid(bbl); bbl = BBL_Next(bbl)) {
    const ADDRINT first = BBL_Address(bbl);
    const LoopImage image(IMG_FindByAddress(first));
    if (image.id && !ShouldCaptureLoopSnapshotImage(image.name, image.main)) continue;
    const size_t length = BBL_Size(bbl);
    code.resize(length);
    const size_t copied = length ? PIN_SafeCopy(code.data(), reinterpret_cast<const VOID *>(first), length) : 0;
    for (INS ins = BBL_InsHead(bbl); INS_Valid(ins); ins = INS_Next(ins)) {
      const ADDRINT pc = INS_Address(ins);
      const ADDRINT offset = pc - first;
      const bool available = pc >= first && offset < copied && INS_Size(ins) <= copied - offset;
      StaticMeta *sm = GetOrCreateMeta(ins, pc, image, available ? code.data() + offset : NULL);

      if (INS_IsBranch(ins)) INS_InsertCall(ins, IPOINT_TAKEN_BRANCH, (AFUNPTR)OnTakenBranch, IARG_THREAD_ID, IARG_PTR, sm, IARG_BRANCH_TARGET_ADDR, IARG_END);

      if (KnobDebug.Value()) INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)LogChildLoop, IARG_THREAD_ID, IARG_ADDRINT, sm->addr, IARG_END);
      INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CapIf, IARG_THREAD_ID, IARG_PTR, sm, IARG_REG_VALUE, REG_STACK_PTR, IARG_END);

      if (INS_IsCall(ins) || (INS_IsBranch(ins) && !INS_HasFallThrough(ins))) {
        INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)ObserveTransfer, IARG_THREAD_ID,
                       IARG_PTR, sm, IARG_BRANCH_TARGET_ADDR, IARG_UINT32,
                       (UINT32)INS_IsCall(ins), IARG_END);
      }
      if (INS_IsRet(ins)) INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)OnRet, IARG_THREAD_ID, IARG_REG_VALUE, REG_STACK_PTR, IARG_END);

      if (INS_IsMemoryWrite(ins))     INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CapRecordMemW, IARG_THREAD_ID, IARG_PTR, sm, IARG_MEMORYWRITE_EA, IARG_REG_VALUE, REG_GAX, IARG_REG_VALUE, REG_GBX, IARG_REG_VALUE, REG_GCX, IARG_REG_VALUE, REG_GDX, IARG_REG_VALUE, REG_GSI, IARG_REG_VALUE, REG_GDI, IARG_REG_VALUE, REG_STACK_PTR, IARG_REG_VALUE, REG_GBP RANSACK_EXTRA_REG_ARGS, IARG_END);
      else if (INS_IsMemoryRead(ins)) INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CapRecordMemR, IARG_THREAD_ID, IARG_PTR, sm, IARG_MEMORYREAD_EA,  IARG_REG_VALUE, REG_GAX, IARG_REG_VALUE, REG_GBX, IARG_REG_VALUE, REG_GCX, IARG_REG_VALUE, REG_GDX, IARG_REG_VALUE, REG_GSI, IARG_REG_VALUE, REG_GDI, IARG_REG_VALUE, REG_STACK_PTR, IARG_REG_VALUE, REG_GBP RANSACK_EXTRA_REG_ARGS, IARG_END);
      else                            INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CapRecordNoMem, IARG_THREAD_ID, IARG_PTR, sm,                       IARG_REG_VALUE, REG_GAX, IARG_REG_VALUE, REG_GBX, IARG_REG_VALUE, REG_GCX, IARG_REG_VALUE, REG_GDX, IARG_REG_VALUE, REG_GSI, IARG_REG_VALUE, REG_GDI, IARG_REG_VALUE, REG_STACK_PTR, IARG_REG_VALUE, REG_GBP RANSACK_EXTRA_REG_ARGS, IARG_END);
    }
  }
}

static VOID CapIf(THREADID tid, const StaticMeta *sm, ADDRINT sp) {
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || !sm) return;
  if (td->cap.recording && sm->addr == td->cap.key.header && !MatchesHeader(td->cap.key, sm))
    StopAndCommitCapture(td, "code_replaced");
  if (!td->cap.recording && td->cap.armed && MatchesHeader(td->cap.key, sm)) {
    td->cap.headerSp = sp;
    StartCaptureAtHeader(td, sm);
  }
}

static void CapRecordNoMem(THREADID tid, const StaticMeta *sm, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS) {
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || !sm || !td->cap.recording) return;
  RecordCapturedInstruction(td, sm, 'I', false, 0, false, false, eax, ebx, ecx, edx, esi, edi, esp, ebp RANSACK_EXTRA_REG_FORWARD);
}

static void CapRecordMemR(THREADID tid, const StaticMeta *sm, ADDRINT ea, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS) {
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || !sm || !td->cap.recording) return;
  RecordCapturedInstruction(td, sm, 'R', true, ea, true, false, eax, ebx, ecx, edx, esi, edi, esp, ebp RANSACK_EXTRA_REG_FORWARD);
}

static void CapRecordMemW(THREADID tid, const StaticMeta *sm, ADDRINT ea, ADDRINT eax, ADDRINT ebx, ADDRINT ecx, ADDRINT edx, ADDRINT esi, ADDRINT edi, ADDRINT esp, ADDRINT ebp RANSACK_EXTRA_REG_PARAMS) {
  TData *td = (TData *)PIN_GetThreadData(gTlsKey, tid);
  if (!td || !sm || !td->cap.recording) return;
  RecordCapturedInstruction(td, sm, 'W', true, ea, false, true, eax, ebx, ecx, edx, esi, edi, esp, ebp RANSACK_EXTRA_REG_FORWARD);
}
