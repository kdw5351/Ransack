// Count calls per process. The host reads the latest cumulative checkpoint.
#include <atomic>

namespace io_counts {
struct Counter {
  std::atomic<UINT64> value;
  Counter() : value(0) {}
};

typedef std::map<string, Counter> Registry;
static Registry *counters = NULL;
static PIN_LOCK lock;
static UINT32 sequence = 0;
static UINT64 saved = 0;
static bool finalized = false;

static void Initialize() {
  PIN_InitLock(&lock);
  counters = new Registry();
}

static Counter *Register(const IoActivityRule &rule) {
  const string fields = "{\"api\":\"" + JsonEscape(rule.func) +
      "\",\"group\":\"" + JsonEscape(rule.group) +
      "\",\"kind\":\"" + JsonEscape(rule.kind) + "\",\"count\":";
  PIN_GetLock(&lock, 1);
  // std::map preserves the addresses passed to Pin when new images load.
  Counter *entry = &(*counters)[fields];
  PIN_ReleaseLock(&lock);
  return entry;
}

static VOID PIN_FAST_ANALYSIS_CALL Increment(Counter *entry) {
  entry->value.fetch_add(1, std::memory_order_relaxed);
}

static bool Publish(const string &path, const string &payload) {
  const string tmp = path + ".tmp";
  HANDLE file = CreateFileA(tmp.c_str(), GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file == INVALID_HANDLE_VALUE) return false;
  DWORD written = 0;
  const bool ok = WriteFile(file, payload.data(), (DWORD)payload.size(), &written, NULL)
                  && written == payload.size();
  const bool closed = CloseHandle(file) != 0;
  return ok && closed && MoveFileA(tmp.c_str(), path.c_str());
}

static void Save(bool final) {
  if (!counters) return;
  PIN_GetLock(&lock, 1);
  if (!finalized) {
    std::ostringstream rows;
    UINT64 total = 0;
    for (Registry::const_iterator it = counters->begin(); it != counters->end(); ++it) {
      const UINT64 count = it->second.value.load(std::memory_order_relaxed);
      if (!count) continue;
      if (total) rows << ',';
      rows << it->first << count << '}';
      total += count;
    }
    // A final record is mandatory even for zero I/O or unchanged counts.
    if (final || total != saved) {
      std::ostringstream filename, record;
      filename << "io_summary_" << sequence + 1 << ".jsonl";
      record << "{\"version\":1,\"seq\":" << sequence + 1
             << ",\"final\":" << (final ? "true" : "false")
             << ",\"total_events\":" << total << ",\"counts\":[" << rows.str() << "]}\n";
      if (Publish(JoinPath(gOutputDirectory, filename.str()), record.str())) {
        ++sequence;
        saved = total;
        finalized = final;
      }
    }
  }
  PIN_ReleaseLock(&lock);
}
}  // namespace io_counts
