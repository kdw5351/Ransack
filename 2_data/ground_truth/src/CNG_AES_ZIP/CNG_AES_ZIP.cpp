// CNG_AES_ZIP.exe (mode 1)
// The build compiles the providers and the fixed-vector driver separately.
#if defined(GT_UNIT_WIN)
#include "common/CNG_AES.inc"
#elif defined(GT_UNIT_ARCHIVE)
#include "common/fixture.h"

#include <cstring>
#include <vector>

namespace {
using Bytes = std::vector<uint8_t>;

void put16(Bytes& dst, uint32_t n) {
    dst.push_back(static_cast<uint8_t>(n));
    dst.push_back(static_cast<uint8_t>(n >> 8));
}

void put32(Bytes& dst, uint32_t n) {
    put16(dst, n);
    put16(dst, n >> 16);
}

uint32_t crc32_zip(const uint8_t* data, uint32_t length) {
    uint32_t crc = 0xffffffffu;
    for (uint32_t i = 0; i < length; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
    }
    return crc ^ 0xffffffffu;
}

// One final fixed-Huffman DEFLATE block per entry (RFC 1951, section 3.2.6).
class FixedBlock {
    Bytes& bytes;
    uint32_t pending = 0;
    unsigned count = 0;

    void bits(uint32_t value, unsigned width) {
        pending |= value << count;
        count += width;
        while (count >= 8) {
            bytes.push_back(static_cast<uint8_t>(pending));
            pending >>= 8;
            count -= 8;
        }
    }

    void symbol(unsigned s) {
        unsigned code, width;
        if (s < 144)      { code = 0x30 + s;       width = 8; }
        else if (s < 256) { code = 0x190 + s - 144; width = 9; }
        else if (s < 280) { code = s - 256;         width = 7; }
        else              { code = 0xc0 + s - 280;  width = 8; }
        // Huffman codes appear most-significant bit first in the bit stream.
        while (width) bits((code >> --width) & 1u, 1);
    }

    void repeat(unsigned length) {
        static constexpr unsigned base[] = {
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
            35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
        };
        unsigned index = 0;
        while (index < 28 && base[index + 1] <= length) ++index;
        symbol(257 + index);
        if (index >= 8 && index < 28)
            bits(length - base[index], index / 4 - 1);
        bits(0, 5);  // Distance code 0 repeats the previous byte.
    }

public:
    explicit FixedBlock(Bytes& dst) : bytes(dst) {}

    void encode(const uint8_t* src, uint32_t length) {
        bits(3, 3);
        for (uint32_t i = 0; i < length;) {
            const uint8_t value = src[i++];
            symbol(value);
            uint32_t end = i;
            while (end < length && src[end] == value) ++end;
            while (end - i >= 3) {
                const unsigned n = end - i > 258 ? 258 : end - i;
                repeat(n);
                i += n;
            }
            while (i < end) symbol(src[i++]);
        }
        symbol(256);
        if (count) bytes.push_back(static_cast<uint8_t>(pending));
    }
};

struct Entry {
    const char* name;
    Bytes compressed;
    uint32_t crc;
    uint32_t offset;

    void header(Bytes& zip, uint32_t raw_size, bool central) const {
        put32(zip, central ? 0x02014b50u : 0x04034b50u);
        if (central) put16(zip, 20);
        put16(zip, 20);  // ZIP version needed
        put16(zip, 0);
        put16(zip, 8);   // Raw DEFLATE
        put16(zip, 0);
        put16(zip, 0x21);  // DOS date 1980-01-01
        put32(zip, crc);
        put32(zip, static_cast<uint32_t>(compressed.size()));
        put32(zip, raw_size);
        put16(zip, 5);
        put16(zip, 0);
        if (central) {
            put16(zip, 0);  // Comment length
            put16(zip, 0);  // Disk number
            put16(zip, 0);  // Internal attributes
            put32(zip, 0);  // External attributes
            put32(zip, offset);
        }
        zip.insert(zip.end(), name, name + 5);
    }
};
}  // namespace

bool pack_zip(const Input& in, Output& out) {
    if (in.size != 64 && in.size != 4096) return false;
    const uint32_t half = in.size / 2;
    Entry entries[] = {{"a.txt", {}, 0, 0}, {"b.txt", {}, 0, 0}};
    Bytes zip;
    zip.reserve(4080);
    for (unsigned i = 0; i < 2; ++i) {
        Entry& e = entries[i];
        const uint8_t* data = in.data + i * half;
        e.offset = static_cast<uint32_t>(zip.size());
        e.crc = crc32_zip(data, half);
        FixedBlock(e.compressed).encode(data, half);
        e.header(zip, half, false);
        zip.insert(zip.end(), e.compressed.begin(), e.compressed.end());
    }
    const auto start = static_cast<uint32_t>(zip.size());
    for (const Entry& e : entries) e.header(zip, half, true);
    const auto length = static_cast<uint32_t>(zip.size()) - start;
    put32(zip, 0x06054b50u);
    put16(zip, 0);
    put16(zip, 0);
    put16(zip, 2);
    put16(zip, 2);
    put32(zip, length);
    put32(zip, start);
    put16(zip, 0);
    if (zip.size() > 4080) return false;
    std::memcpy(out.data, zip.data(), zip.size());
    out.size = static_cast<uint32_t>(zip.size());
    return true;
}
#else
#include "common/driver.h"

bool cng_aes(const Input&, Output&);
bool pack_zip(const Input&, Output&);

static bool execute(const Input& in, const Input& aux, bool alternate,
                    Output& first, Output& second) {
    Output packed{};
    if (!pack_zip(in, packed) || packed.size > 4080) return false;
    Input staged = in;
    std::memcpy(staged.data, packed.data, packed.size);
    const uint8_t pad = static_cast<uint8_t>(16 - packed.size % 16);
    staged.size = packed.size + pad;
    std::memset(staged.data + packed.size, pad, pad);
    return cng_aes(staged, first);
}

#include "common/main.inc"
#endif
