#include "schema.h"

#include <array>
#include <string>

namespace ilink3 {

namespace {
const MessageInfo kMessages[] = {
#include "schema_table.inc"
};
}  // namespace

const MessageInfo* findMessageInfo(uint16_t templateId) {
    for (const auto& m : kMessages)
        if (m.templateId == templateId) return &m;
    return nullptr;
}

std::string templateName(uint16_t templateId) {
    if (const MessageInfo* info = findMessageInfo(templateId)) return info->name;
    return "Unknown" + std::to_string(templateId);
}

std::optional<std::string> validateLayout(const MessageView& msg, const MessageInfo& info) {
    const size_t total = msg.size();
    size_t pos = kFrameOverhead + msg.blockLength();
    if (pos > total)
        return "message length " + std::to_string(total) + " is shorter than header + BlockLength (" +
               std::to_string(pos) + ")";
    for (const char* part = info.varParts; *part; ++part) {
        if (*part == 'G') {
            if (pos + kGroupSizeEncodingLength > total)
                return "truncated repeating group header at byte " + std::to_string(pos);
            uint16_t entryLen = readLE<uint16_t>(msg.data() + pos);
            uint8_t count = msg.data()[pos + 2];
            pos += kGroupSizeEncodingLength + static_cast<size_t>(entryLen) * count;
        } else {
            if (pos + kVarDataLengthSize > total)
                return "truncated var data length at byte " + std::to_string(pos);
            pos += kVarDataLengthSize + readLE<uint16_t>(msg.data() + pos);
        }
        if (pos > total) return "repeating group / var data overruns the message (needs " + std::to_string(pos) +
                                " bytes, have " + std::to_string(total) + ")";
    }
    if (pos != total)
        return "message has " + std::to_string(total - pos) + " unexpected trailing bytes (SOFH length " +
               std::to_string(total) + ", decoded length " + std::to_string(pos) + ")";
    return std::nullopt;
}

}  // namespace ilink3
