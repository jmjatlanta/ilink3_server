// Low level Simple Binary Encoding helpers for the CME iLink 3 wire format.
//
// Wire layout of every message:
//   SOFH (4 bytes):           uint16 MessageLength (whole message incl. SOFH), uint16 EncodingType (0xCAFE)
//   SBE header (8 bytes):     uint16 BlockLength, uint16 TemplateId, uint16 SchemaId, uint16 Version
//   Root block (BlockLength), then repeating groups / var data.
// Everything is little-endian.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace ilink3 {

constexpr uint16_t kSbeEncodingType = 0xCAFE;
constexpr size_t kSofhSize = 4;
constexpr size_t kHeaderSize = 8;
constexpr size_t kFrameOverhead = kSofhSize + kHeaderSize;
constexpr uint16_t kSchemaId = 8;
constexpr uint16_t kSchemaVersion = 5;
constexpr size_t kGroupSizeEncodingLength = 3;  // uint16 blockLength + uint8 numInGroup
constexpr size_t kVarDataLengthSize = 2;        // uint16 length

constexpr uint8_t kUInt8Null = 0xFF;
constexpr uint16_t kUInt16Null = 0xFFFF;
constexpr uint32_t kUInt32Null = 0xFFFFFFFFu;
constexpr uint64_t kUInt64Null = 0xFFFFFFFFFFFFFFFFull;
constexpr int64_t kPriceNull = 0x7FFFFFFFFFFFFFFFll;  // PRICENULL9 mantissa null value

template <typename T>
inline T readLE(const uint8_t* p) {
    static_assert(std::is_integral_v<T>);
    using U = std::make_unsigned_t<T>;
    U v = 0;
    for (size_t i = 0; i < sizeof(T); ++i) v |= static_cast<U>(static_cast<U>(p[i]) << (8 * i));
    return static_cast<T>(v);
}

template <typename T>
inline void writeLE(uint8_t* p, T value) {
    static_assert(std::is_integral_v<T>);
    using U = std::make_unsigned_t<T>;
    U v = static_cast<U>(value);
    for (size_t i = 0; i < sizeof(T); ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

// Read-only view over one complete framed message (starting at the SOFH).
class MessageView {
public:
    MessageView() = default;
    MessageView(const uint8_t* data, size_t size) : data_(data), size_(size) {}

    size_t size() const { return size_; }
    const uint8_t* data() const { return data_; }
    uint16_t sofhLength() const { return readLE<uint16_t>(data_); }
    uint16_t encodingType() const { return readLE<uint16_t>(data_ + 2); }
    uint16_t blockLength() const { return readLE<uint16_t>(data_ + 4); }
    uint16_t templateId() const { return readLE<uint16_t>(data_ + 6); }
    uint16_t schemaId() const { return readLE<uint16_t>(data_ + 8); }
    uint16_t version() const { return readLE<uint16_t>(data_ + 10); }

    // Root block access. Offsets are relative to the start of the root block.
    const uint8_t* block() const { return data_ + kFrameOverhead; }
    template <typename T>
    T get(size_t offset) const { return readLE<T>(block() + offset); }
    // Fixed-length char field, truncated at the first NUL.
    std::string str(size_t offset, size_t length) const;
    // Raw bytes of a fixed-length field.
    std::string_view raw(size_t offset, size_t length) const {
        return {reinterpret_cast<const char*>(block() + offset), length};
    }

private:
    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
};

// Builds one framed message. The root block is zero-initialised; set fields by offset.
class MessageBuilder {
public:
    MessageBuilder(uint16_t templateId, uint16_t blockLength, uint16_t version = kSchemaVersion);

    template <typename T>
    MessageBuilder& put(size_t offset, T value) {
        writeLE<T>(buf_.data() + kFrameOverhead + offset, value);
        return *this;
    }
    // Fixed-length char field, NUL padded (and truncated if too long).
    MessageBuilder& putStr(size_t offset, size_t length, std::string_view value);
    MessageBuilder& putRaw(size_t offset, std::string_view bytes);

    // Appends a repeating group header and returns the index of its first entry in the buffer.
    size_t appendGroup(uint16_t entryBlockLength, uint8_t count);
    // Writes into a group entry previously created by appendGroup (absolute buffer offset).
    template <typename T>
    void putAt(size_t absOffset, T value) { writeLE<T>(buf_.data() + absOffset, value); }
    void putStrAt(size_t absOffset, size_t length, std::string_view value);
    // Appends a DATA var field (uint16 length + bytes).
    void appendData(std::string_view bytes);

    std::vector<uint8_t> finish();

private:
    std::vector<uint8_t> buf_;
};

// True when every character before the first NUL is printable ASCII and every byte after it is NUL.
bool isPrintablePadded(std::string_view field);
// True when every byte of the field is NUL (or space) - i.e. "empty" in iLink 3 terms.
bool isEmptyField(std::string_view field);

std::string hexDump(const uint8_t* data, size_t size, size_t maxBytes = 64);

}  // namespace ilink3
