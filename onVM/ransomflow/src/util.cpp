static string ToLowerStr(const string &s) {
  string t = s;
  for (size_t i = 0; i < t.size(); ++i) t[i] = (char)std::tolower((unsigned char)t[i]);
  return t;
}

static string Trim(const string &s) {
  size_t b = s.find_first_not_of(" \t\r\n");
  if (b == string::npos) return "";
  size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}

static string HexAddr(ADDRINT x, bool withPrefix, bool fixedWidth) {
  std::ostringstream oss;
  if (withPrefix) oss << "0x";
  if (fixedWidth) oss << std::setw(sizeof(ADDRINT) * 2) << std::setfill('0');
  oss << std::hex << (unsigned long long)x;
  return oss.str();
}

static string BaseNameLower(const string &path) {
  size_t p1 = path.find_last_of('\\'), p2 = path.find_last_of('/');
  size_t p = string::npos;
  if (p1 != string::npos && p2 != string::npos) p = (p1 > p2) ? p1 : p2;
  else if (p1 != string::npos) p = p1;
  else p = p2;
  string base = (p == string::npos) ? path : path.substr(p + 1);
  return ToLowerStr(base);
}

static string JsonEscape(const string &s) {
  std::ostringstream oss;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    switch (c) {
    case '"':  oss << "\\\""; break;
    case '\\': oss << "\\\\"; break;
    case '\n': oss << "\\n";  break;
    case '\r': oss << "\\r";  break;
    case '\t': oss << "\\t";  break;
    default:
      if ((unsigned char)c < 0x20) oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)c;
      else oss << c;
      break;
    }
  }
  return oss.str();
}

static string QuoteDebugValue(const string &value) {
  std::ostringstream oss;
  oss << '"';
  for (size_t i = 0; i < value.size(); ++i) {
    const char c = value[i];
    switch (c) {
    case '\\': oss << "\\\\"; break;
    case '"':  oss << "\\\""; break;
    case '\r': oss << "\\r";  break;
    case '\n': oss << "\\n";  break;
    case '\t': oss << "\\t";  break;
    default:   oss << c;      break;
    }
  }
  oss << '"';
  return oss.str();
}

DebugLogBuilder::DebugLogBuilder() {}
DebugLogBuilder::DebugLogBuilder(const string &message) { message_ = message; }
DebugLogBuilder::DebugLogBuilder(const char *message) { message_ = message ? message : ""; }
DebugLogBuilder &DebugLogBuilder::Message(const string &text) { message_ = text; return *this; }

DebugLogBuilder &DebugLogBuilder::AppendField(const char *key, const string &value, bool quoted) {
  std::ostringstream oss;
  oss << key << "=";
  if (quoted) oss << QuoteDebugValue(value);
  else oss << value;
  fields_.push_back(oss.str());
  return *this;
}

DebugLogBuilder &DebugLogBuilder::Field(const char *key, const string &value) { return AppendField(key, value, true); }
DebugLogBuilder &DebugLogBuilder::Field(const char *key, const char *value) { return Field(key, string(value ? value : "")); }
DebugLogBuilder &DebugLogBuilder::Field(const char *key, UINT64 value) { std::ostringstream oss; oss << value; return AppendField(key, oss.str(), false); }
DebugLogBuilder &DebugLogBuilder::Hex(const char *key, ADDRINT value) { return AppendField(key, HexAddr(value), false); }
DebugLogBuilder &DebugLogBuilder::Flag(const char *key, bool value) { return AppendField(key, value ? "1" : "0", false); }

string DebugLogBuilder::Build() const {
  std::ostringstream oss;
  oss << message_;
  for (size_t i = 0; i < fields_.size(); ++i) {
    if (!message_.empty() || i > 0) oss << " ";
    oss << fields_[i];
  }
  return Trim(oss.str());
}

static string BuildDebugPrefix(const char *scope) {
  std::ostringstream oss;
  oss << "[" << std::setw(10) << std::setfill('0') << GetTickCount64() << "ms]" << "[" << kArchSuffix << "]";
  if (scope && *scope) oss << "[" << scope << "]";
  return oss.str();
}

static void WriteDebugLine(const string &line) {
  if (gOutputDirectory.empty()) return;
  const string logPath = JoinPath(gOutputDirectory, "debug_log.txt");
  // Allow only concurrent readers until this handle closes.
  HANDLE hFile = CreateFileA(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hFile != INVALID_HANDLE_VALUE) {
    DWORD written;
    WriteFile(hFile, line.c_str(), (DWORD)line.length(), &written, NULL);
    WriteFile(hFile, "\n", 1, &written, NULL);
    CloseHandle(hFile);
  }
}

static void LogDebug(const char *scope, const string &message) {
  if (!KnobDebug.Value()) return;
  WriteDebugLine(BuildDebugPrefix(scope) + " " + message);
}

static void LogDebug(const char *scope, const DebugLogBuilder &builder) { LogDebug(scope, builder.Build()); }

static const char HEX_DIGITS[] = "0123456789abcdef";

static inline void FastHexAddr(char *&p, ADDRINT v) {
  if (v == 0) { *p++ = '0'; return; }
  char buf[16];
  int i = 0;
  while (v) { buf[i++] = HEX_DIGITS[v & 0xF]; v >>= 4; }
  while (i > 0) *p++ = buf[--i];
}

static string EscapeCsv(const string &s) {
  if (s.find_first_of(",\"\n\r") == string::npos) return s;
  string ret = "\"";
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '"') ret += "\"\"";
    else ret += s[i];
  }
  ret += "\"";
  return ret;
}

// Rename the temporary debug trace at shutdown.
static string GetCurrentTracePath(bool tmp) {
  const string base = JoinPath(gOutputDirectory, "global_trace");
  return base + (tmp ? ".tmp" : ".done");
}

static bool EnsureGlobalTraceHandle() {
  if (!KnobDebug.Value()) return false;
  if (gTraceHandle != INVALID_HANDLE_VALUE) return true;
  if (gOutputDirectory.empty()) return false;
  gTracePath = GetCurrentTracePath(true);
  gTraceHandle = CreateFileA(gTracePath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  return gTraceHandle != INVALID_HANDLE_VALUE;
}

// Caller must hold gTraceLock.
static void FlushGlobalBuffer() {
  if (gGlobalBuffer.empty()) return;
  if (!EnsureGlobalTraceHandle()) { gGlobalBuffer.clear(); return; }
  DWORD written = 0;
  WriteFile(gTraceHandle, gGlobalBuffer.data(), (DWORD)gGlobalBuffer.size(), &written, NULL);
  gGlobalBuffer.clear();
}

static void WriteGlobalTrace(const string &s) {
  if (s.empty() || !KnobDebug.Value()) return;
  PIN_GetLock(&gTraceLock, 1);
  gGlobalBuffer.append(s);
  const size_t threshold = (size_t)KnobChunkBytes.Value();
  if (threshold && gGlobalBuffer.size() >= threshold) FlushGlobalBuffer();
  PIN_ReleaseLock(&gTraceLock);
}

static void BufferedWriteText(TData *td, const string &text) {
  if (!td || text.empty() || !KnobDebug.Value()) return;
  td->loopBuf.append(text);
  const size_t threshold = (size_t)KnobChunkBytes.Value();
  if (threshold && td->loopBuf.size() >= threshold) FlushBuffer(td);
}

static void FlushBuffer(TData *td) {
  if (!td || td->loopBuf.empty()) return;
  WriteGlobalTrace(td->loopBuf);
  td->loopBuf.clear();
}

static string HexAddr(ADDRINT v) { return HexAddr(v, false, false); }

static bool PathLooksSystemImage(const string &pathLower) {
  return pathLower.find("\\windows\\") != string::npos
      || pathLower.find("/windows/") != string::npos
      || pathLower.find("\\syswow64\\") != string::npos;
}

static bool EnsureDirectoryChain(const string &path) {
  if (path.empty()) return false;
  for (size_t i = 1; i <= path.size(); ++i) {
    char c = (i < path.size()) ? path[i] : '\0';
    if (c == '\\' || c == '/' || c == '\0') CreateDirectoryA(path.substr(0, i).c_str(), NULL);
  }
  return true;
}

static bool WriteWholeBinaryFile(const string &path, const unsigned char *data, size_t size) {
  HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  bool ok = (h != INVALID_HANDLE_VALUE);
  if (ok) {
    while (size) {
      DWORD written = 0;
      DWORD request = (DWORD)(size > (1u << 30) ? (1u << 30) : size);
      if (!WriteFile(h, data, request, &written, NULL) || !written || written > request) {
        ok = false;
        break;
      }
      size -= written;
      data += written;
    }
    if (!CloseHandle(h)) ok = false;
  }
  if (!ok) gOutputFailed.store(true);
  return ok;
}

static bool WriteWholeTextFile(const string &path, const string &text) {
  return WriteWholeBinaryFile(path, reinterpret_cast<const unsigned char *>(text.data()), text.size());
}

static bool InitChunkedLog(ChunkedLog *log, const string &full_path_with_suffix, size_t chunk_bytes) {
  if (!log) return false;
  size_t dot = full_path_with_suffix.find_last_of('.');
  if (dot == string::npos) { log->base_path = full_path_with_suffix; log->suffix = ""; }
  else { log->base_path = full_path_with_suffix.substr(0, dot); log->suffix = full_path_with_suffix.substr(dot); }
  log->chunk_bytes = chunk_bytes;
  log->next_index = 1;
  log->active = true;
  log->failed = false;
  log->buffer.clear();
  PIN_InitLock(&log->lock);
  return true;
}

// Hold the log lock until the entire chunk has been published.
static void FlushChunkedLogLocked(ChunkedLog *log) {
  if (log->buffer.empty()) return;
  std::ostringstream oss;
  oss << log->base_path << "_" << log->next_index << log->suffix;
  const string path = oss.str();
  const string tmp = path + ".tmp";
  if (!WriteWholeTextFile(tmp, log->buffer) || !MoveFileA(tmp.c_str(), path.c_str())) {
    log->failed = true;
    gOutputFailed.store(true);
    return;
  }
  log->failed = false;
  log->buffer.clear();
  ++log->next_index;
}

static void FlushChunkedLog(ChunkedLog *log) {
  if (!log || !log->active) return;
  PIN_GetLock(&log->lock, 1);
  FlushChunkedLogLocked(log);
  PIN_ReleaseLock(&log->lock);
}

static void AppendChunkedLine(ChunkedLog *log, const string &line) {
  if (!log || !log->active) return;
  PIN_GetLock(&log->lock, 1);
  // Retain a failed chunk for retry without growing the buffer or reporting success.
  if (!log->failed) {
    log->buffer.append(line);
    if (!line.empty() && line[line.size() - 1] != '\n') log->buffer.append("\n");
    if (log->chunk_bytes && log->buffer.size() >= log->chunk_bytes) FlushChunkedLogLocked(log);
  }
  PIN_ReleaseLock(&log->lock);
}

static void FlushCurrentOutputs() {
  FlushChunkedLog(&gImageLog);
  FlushChunkedLog(&gCryptoLog);
  FlushChunkedLog(&gKeyResidueLog);
}

static void MaybeSampleProcessMemory() {
  PROCESS_MEMORY_COUNTERS_EX pmc;
  pmc.cb = (DWORD)sizeof(pmc);
  if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, pmc.cb)) {
    if ((std::size_t)pmc.PeakWorkingSetSize > gPeakWorkingSetBytes) gPeakWorkingSetBytes = (std::size_t)pmc.PeakWorkingSetSize;
  }
  gLastMemorySampleTickMs = GetTickCount64();
}

static size_t GetPeakWorkingSetBytes() { return gPeakWorkingSetBytes; }

static string ResolveSymbolNameRuntime(ADDRINT address) {
  PIN_LockClient();
  string name = RTN_FindNameByAddress((ADDRINT)address);
  PIN_UnlockClient();
  return name.empty() ? "?" : name;
}

static bool ShouldCaptureLoopSnapshotImage(const string &imagePath, bool mainImage) {
  return mainImage || KnobTraceSystemImages.Value() || !PathLooksSystemImage(ToLowerStr(imagePath));
}

static bool ShouldTrackLoopImage(IMG img) {
  return IMG_Valid(img) && ShouldCaptureLoopSnapshotImage(IMG_Name(img), IMG_IsMainExecutable(img));
}

static UINT32 ReserveCaptureId(const LoopKey &key, bool *isNew, bool complete) {
  PIN_GetLock(&gCaptureLock, 1);
  UINT32 id = 0;
  bool created = false;
  if (gCapturedLoopIds) {
    map<LoopKey, UINT32>::iterator it = gCapturedLoopIds->find(key);
    if (it != gCapturedLoopIds->end()) id = it->second;
    else {
      id = gNextCaptureId++;
      // A short copy gets a diagnostic ID without blocking a complete copy.
      if (complete) (*gCapturedLoopIds)[key] = id;
      created = true;
    }
  }
  PIN_ReleaseLock(&gCaptureLock);
  if (isNew) *isNew = created;
  return id;
}

static void AutoFlushOnce() {
  FlushCurrentOutputs();
  PIN_GetLock(&gTraceLock, 1);
  FlushGlobalBuffer();
  PIN_ReleaseLock(&gTraceLock);
}

// An interrupted trace is partial even if every pending write succeeds.
static WinApi::BOOL __stdcall RansomflowConsoleHandler(WinApi::DWORD) {
  gInterrupted.store(true);
  gAutoFlushStop.store(true);
  io_counts::Save(false);
  FlushCurrentOutputs();
  PIN_GetLock(&gTraceLock, 1);
  FlushGlobalBuffer();
  if (gTraceHandle != INVALID_HANDLE_VALUE) {
    CloseHandle(gTraceHandle);
    gTraceHandle = INVALID_HANDLE_VALUE;
  }
  PIN_ReleaseLock(&gTraceLock);
  RenderLoopCaptureSummaries();
  ExitProcess(1);
}

static void InstallConsoleControlHandler() { SetConsoleCtrlHandler(&RansomflowConsoleHandler, 1); }

static VOID AutoFlushThread(VOID *) {
  // Checkpoint I/O after one second and every five seconds. Flush other logs every 30 seconds.
  for (UINT32 tick = 1; !gAutoFlushStop; ++tick) {
    PIN_Sleep(1000);
    if (gAutoFlushStop) break;
    if (tick == 1 || tick % 5 == 0) io_counts::Save(false);
    if (tick % 30 == 0) AutoFlushOnce();
  }
}

static void StartAutoFlushThread() {
  PIN_THREAD_UID uid;
  PIN_SpawnInternalThread(AutoFlushThread, NULL, 0, &uid);
}
