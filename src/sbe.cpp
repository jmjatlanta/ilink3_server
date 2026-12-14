#include "sbe.h"

#include <algorithm>
#include <cstdio>
#include <stdexcept>

namespace ilink3 {

std::string MessageView::str(size_t offset, size_t length) const {
    const char* p = reinterpret_cast<const char*>(block() + offset);
    size_t n = 0;
    while (n < length && p[n] != '\0') ++n;
    return std::string(p, n);
}

MessageBuilder::MessageBuilder(uint16_t templateId, uint16_t blockLength, uint16_t version)
    : buf_(kFrameOverhead + blockLength, 0) {
    writeLE<uint16_t>(buf_.data() + 2, kSbeEncodingType);
    writeLE<uint16_t>(buf_.data() + 4, blockLength);
    writeLE<uint16_t>(buf_.data() + 6, templateId);
    writeLE<uint16_t>(buf_.data() + 8, kSchemaId);
    writeLE<uint16_t>(buf_.data() + 10, version);
}

MessageBuilder& MessageBuilder::putStr(size_t offset, size_t length, std::string_view value) {
    putStrAt(kFrameOverhead + offset, length, value);
    return *this;
}

MessageBuilder& MessageBuilder::putRaw(size_t offset, std::string_view bytes) {
    std::copy(bytes.begin(), bytes.end(), buf_.begin() + static_cast<std::ptrdiff_t>(kFrameOverhead + offset));
    return *this;
}

void MessageBuilder::putStrAt(size_t absOffset, size_t length, std::string_view value) {
    uint8_t* p = buf_.data() + absOffset;
    std::fill(p, p + length, 0);
    std::copy_n(value.begin(), std::min(length, value.size()), p);
}

size_t MessageBuilder::appendGroup(uint16_t entryBlockLength, uint8_t count) {
    size_t at = buf_.size();
    buf_.resize(at + kGroupSizeEncodingLength + static_cast<size_t>(entryBlockLength) * count, 0);
    writeLE<uint16_t>(buf_.data() + at, entryBlockLength);
    buf_[at + 2] = count;
    return at + kGroupSizeEncodingLength;
}

void MessageBuilder::appendData(std::string_view bytes) {
    size_t at = buf_.size();
    buf_.resize(at + kVarDataLengthSize + bytes.size(), 0);
    writeLE<uint16_t>(buf_.data() + at, static_cast<uint16_t>(bytes.size()));
    std::copy(bytes.begin(), bytes.end(), buf_.begin() + static_cast<std::ptrdiff_t>(at + kVarDataLengthSize));
}

std::vector<uint8_t> MessageBuilder::finish() {
    if (buf_.size() > 0xFFFF) throw std::length_error("iLink 3 message exceeds 65535 bytes");
    writeLE<uint16_t>(buf_.data(), static_cast<uint16_t>(buf_.size()));
    return buf_;
}

bool isPrintablePadded(std::string_view field) {
    size_t i = 0;
    for (; i < field.size() && field[i] != '\0'; ++i) {
        unsigned char c = static_cast<unsigned char>(field[i]);
        if (c < 0x20 || c > 0x7E) return false;
    }
    for (; i < field.size(); ++i)
        if (field[i] != '\0') return false;
    return true;
}

bool isEmptyField(std::string_view field) {
    return std::all_of(field.begin(), field.end(), [](char c) { return c == '\0' || c == ' '; });
}

std::string hexDump(const uint8_t* data, size_t size, size_t maxBytes) {
    std::string out;
    char tmp[4];
    for (size_t i = 0; i < size && i < maxBytes; ++i) {
        std::snprintf(tmp, sizeof tmp, "%02x", data[i]);
        out += tmp;
    }
    if (size > maxBytes) out += "...";
    return out;
}

}  // namespace ilink3
