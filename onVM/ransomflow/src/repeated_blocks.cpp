#include <atomic>

namespace repeat_code {
static KNOB<string> LegacyReference(KNOB_MODE_WRITEONCE, "pintool", "repeat_text", "",
                                    "Deprecated compatibility argument (ignored)");
static KNOB<UINT32> Minimum(KNOB_MODE_WRITEONCE, "pintool", "repeat_min", "4",
                            "Minimum block entries");
static const size_t MaxBlocks = 131072;
static const size_t MaxBytes = 64u << 20;

struct Site {
  UINT64 image;
  ADDRINT rva;
  UINT32 size;

  bool operator<(const Site &other) const {
    if (image != other.image) return image < other.image;
    if (rva != other.rva) return rva < other.rva;
    return size < other.size;
  }
};

struct Block {
  std::atomic<UINT64> entries;
  ADDRINT base;
  UINT32 instructions;
  bool main, rejected;
  std::vector<unsigned char> code;
  Block() : entries(0), base(0), instructions(0), main(false), rejected(false) {}
};

struct Coverage {
  std::map<Site, Block> blocks;
  size_t reserved, omitted;
  Coverage() : reserved(0), omitted(0) {}
};
static Coverage *state = NULL;

static bool Initialize() {
  if (Minimum.Value() < 2) return false;
  state = new Coverage();
  return true;
}

static VOID PIN_FAST_ANALYSIS_CALL Count(Block *block) {
  block->entries.fetch_add(1, std::memory_order_relaxed);
}

static bool SameBytes(const Block &block, ADDRINT pc) {
  unsigned char buf[256];
  for (size_t at = 0; at < block.code.size(); ) {
    const size_t left = block.code.size() - at;
    const size_t n = left < sizeof(buf) ? left : sizeof(buf);
    if (PIN_SafeCopy(buf, reinterpret_cast<const VOID *>(pc + at), n) != n ||
        std::memcmp(buf, &block.code[at], n) != 0) return false;
    at += n;
  }
  return true;
}

static VOID Instrument(TRACE trace, VOID *) {
  IMG img = IMG_FindByAddress(TRACE_Address(trace));
  const bool mapped = IMG_Valid(img);
  if (mapped && !ShouldTrackLoopImage(img)) return;
  const ADDRINT base = mapped ? IMG_LowAddress(img) : 0;
  const ADDRINT high = mapped ? IMG_HighAddress(img) : ~ADDRINT(0);
  const UINT64 image = mapped ? static_cast<UINT64>(IMG_Id(img)) + 1 : 0;
  const bool main = mapped && IMG_IsMainExecutable(img);
  Coverage &c = *state;
  for (BBL b = TRACE_BblHead(trace); BBL_Valid(b); b = BBL_Next(b)) {
    const ADDRINT pc = BBL_Address(b);
    const UINT32 size = BBL_Size(b);
    if (!size || pc < base || pc > high || size - 1 > high - pc) continue;
    const Site site = {image, pc - base, size};
    auto found = c.blocks.find(site);
    if (found == c.blocks.end()) {
      if (c.blocks.size() >= MaxBlocks || size > MaxBytes - c.reserved) {
        ++c.omitted;
        continue;
      }
      Block &block = c.blocks[site];
      block.base = base;
      block.main = main;
      block.instructions = BBL_NumIns(b);
      block.code.resize(size);
      c.reserved += size;
      block.rejected = PIN_SafeCopy(&block.code[0], reinterpret_cast<const VOID *>(pc), size) != size;
      found = c.blocks.find(site);
    } else {
      // Recompilation must not pool counts from different instructions.
      Block &block = found->second;
      if (block.rejected || block.instructions != BBL_NumIns(b) ||
          block.base != base || block.main != main || !SameBytes(block, pc)) {
        block.rejected = true;
        continue;
      }
    }
    Block &block = found->second;
    if (!block.rejected)
      BBL_InsertCall(b, IPOINT_BEFORE, AFUNPTR(Count), IARG_FAST_ANALYSIS_CALL,
                     IARG_PTR, &block, IARG_END);
  }
}

static void Finish() {
  Coverage &c = *state;
  std::ostringstream rows;
  std::vector<unsigned char> bytes;
  size_t kept = 0, regions = 0, rejected = 0;
  UINT64 image = 0, last = 0;
  for (const auto &item : c.blocks) {
    const Site &site = item.first;
    const Block &block = item.second;
    if (block.rejected) { ++rejected; continue; }
    const UINT64 count = block.entries.load(std::memory_order_relaxed);
    if (count < Minimum.Value()) continue;

    // Track the inclusive end so a 32-bit block can end at 0xffffffff.
    const UINT64 start = site.rva;
    const bool separate = !kept || image != site.image || (start > last && start - last > 1);
    const size_t back = separate || start > last ? 0 : static_cast<size_t>(last - start + 1);
    const size_t offset = bytes.size() - back;
    const size_t shared = back < site.size ? back : site.size;
    if (shared && std::memcmp(&bytes[offset], &block.code[0], shared) != 0) {
      ++rejected;
      continue;
    }
    bytes.insert(bytes.end(), block.code.begin() + shared, block.code.end());
    const UINT64 end = start + site.size - 1;
    if (separate) ++regions;
    if (separate || last < end) last = end;
    image = site.image;
    if (kept) rows << ',';
    rows << '[' << image << ',' << block.base << ',' << (block.main ? 1 : 0) << ','
         << start << ',' << site.size << ',' << block.instructions << ','
         << count << ',' << offset << ']';
    ++kept;
  }

  const string root = JoinPath(gOutputDirectory, "blocks_1");
  bool ok = bytes.empty() ? WriteWholeTextFile(root + ".bin", "") :
            WriteWholeBinaryFile(root + ".bin", &bytes[0], bytes.size());
  std::ostringstream summary;
  summary << "{\"version\":4,\"bitness\":" << 8 * sizeof(ADDRINT)
          << ",\"minimum\":" << Minimum.Value() << ",\"regions\":" << regions
          << ",\"matched\":" << c.blocks.size() << ",\"rejected\":" << rejected
          << ",\"omitted\":" << c.omitted << ",\"blocks\":" << kept
          << ",\"bytes\":" << bytes.size()
          << ",\"columns\":[\"image_id\",\"image_base\",\"main\",\"rva\","
             "\"size\",\"instructions\",\"entries\",\"offset\"]"
          << ",\"rows\":[" << rows.str() << ']'
          << ",\"complete\":" << (ok ? "true" : "false") << "}\n";
  WriteWholeTextFile(root + ".json", summary.str());
}
} // namespace repeat_code
