namespace {

static string BuildLoopStem(UINT32 captureId) { std::ostringstream oss; oss << "loop_" << captureId; return oss.str(); }
static string JsonBool(bool value) { return value ? "true" : "false"; }
static string JsonNullOrQuoted(const string &value) { return value.empty() ? "null" : "\"" + JsonEscape(value) + "\""; }
static string JsonNullOrHex(ADDRINT value) { return value == 0 ? "null" : "\"" + HexAddr(value) + "\""; }

}

static bool CaptureLoopArtifacts(UINT32 captureId, ThreadState *threadState, const LoopKey &key,
                                 const ThreadLoopState &loopState, const PendingLoopSnapshot &snapshot) {
  const string &imagePath = snapshot.image;
  const string &functionName = snapshot.function;
  const size_t copiedBytes = snapshot.bytes.size();
  const string name = BuildLoopStem(captureId) + ".bin";
  const bool snapshotWritten = copiedBytes && copiedBytes == key.loop_end - key.header &&
      WriteWholeBinaryFile(JoinPath(gOutputDirectory, name), snapshot.bytes.data(), copiedBytes);
  const string snapshotName = snapshotWritten ? name : "";

  std::ostringstream body;
  body << "{\n"
       << "  \"loop_id\": " << captureId << ",\n"
       << "  \"thread_id\": " << (threadState ? threadState->os_tid : 0) << ",\n"
       << "  \"pin_thread_id\": " << (threadState ? threadState->pin_tid : 0) << ",\n"
       << "  \"iteration_at_capture\": " << loopState.iterations << ",\n"
       << "  \"header\": \"" << HexAddr(key.header) << "\",\n"
       << "  \"backedge\": \"" << HexAddr(key.backedge) << "\",\n"
       << "  \"loop_end\": \"" << HexAddr(key.loop_end) << "\",\n"
       << "  \"range_size\": " << (key.loop_end - key.header) << ",\n"
       << "  \"snapshot_written\": " << JsonBool(snapshotWritten) << ",\n"
       << "  \"snapshot_file\": " << JsonNullOrQuoted(snapshotName) << ",\n"
       << "  \"snapshot_bytes\": " << (snapshotWritten ? copiedBytes : 0) << ",\n"
       << "  \"snapshot_complete\": " << JsonBool(snapshotWritten) << ",\n"
       << "  \"safe_copy_bytes\": " << copiedBytes << ",\n"
       << "  \"capture_end_reason\": \"" << JsonEscape(loopState.end_reason) << "\",\n"
       << "  \"capture_complete\": " << JsonBool(loopState.end_reason == "iteration_end") << ",\n"
       << "  \"image_path\": \"" << JsonEscape(imagePath) << "\",\n"
       << "  \"function_name\": \"" << JsonEscape(functionName) << "\",\n"
       << "  \"control_transfer_refs\": [\n";

  bool first = true;
  for (const auto &entry : loopState.observed_targets) {
    const ControlFlowObservation &site = entry.second;
    if (!site.seen || entry.first < key.header || entry.first >= key.loop_end) continue;
    const ADDRINT target = site.multiple_targets ? 0 : site.target;
    string symbol;
    if (target) {
      symbol = ResolveSymbolNameRuntime(target);
      if (symbol == "?") symbol.clear();
    }
    if (!first) body << ",\n";
    first = false;
    body << "    {\"instruction_index\": " << site.instruction_index
         << ", \"index_source\": \"capture\""
         << ", \"address\": \"" << HexAddr(entry.first) << "\""
         << ", \"kind\": \"" << (site.is_call ? "call" : "jmp") << "\""
         << ", \"target_address\": " << JsonNullOrHex(target)
         << ", \"target_symbol\": " << JsonNullOrQuoted(symbol)
         << ", \"target_source\": \"observed\""
         << ", \"multiple_targets\": " << JsonBool(site.multiple_targets)
         << "}";
  }
  if (!first) body << "\n";
  body << "  ]\n}\n";

  return WriteWholeTextFile(JoinPath(gOutputDirectory, BuildLoopStem(captureId) + ".json"), body.str()) && snapshotWritten;
}
