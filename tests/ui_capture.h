#pragma once

#include "imgui.h"
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace ds::test {

inline bool captureUiFrame(const std::filesystem::path& path, std::string* error = nullptr) {
    ImGuiContext* ctx = ImGui::GetCurrentContext();
    if (!ctx) {
        if (error) *error = "No active ImGui context";
        return false;
    }
    const ImGuiIO& io = ImGui::GetIO();
    const int width = io.DisplaySize.x > 1.0f ? static_cast<int>(io.DisplaySize.x) : 1280;
    const int height = io.DisplaySize.y > 1.0f ? static_cast<int>(io.DisplaySize.y) : 800;

    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }

    // Software-rasterize ImDrawData solid/clipped rects into a 24-bit BGR BMP buffer.
    const int rowStride = ((width * 3 + 3) & ~3);
    std::vector<uint8_t> pixels(static_cast<size_t>(rowStride) * static_cast<size_t>(height), 0x14);

    if (const ImDrawData* drawData = ImGui::GetDrawData()) {
        for (int n = 0; n < drawData->CmdListsCount; ++n) {
            const ImDrawList* list = drawData->CmdLists[n];
            if (!list) continue;
            for (int i = 0; i + 2 < list->IdxBuffer.Size; i += 3) {
                const ImDrawVert& v0 = list->VtxBuffer[list->IdxBuffer[i]];
                const ImDrawVert& v1 = list->VtxBuffer[list->IdxBuffer[i + 1]];
                const ImDrawVert& v2 = list->VtxBuffer[list->IdxBuffer[i + 2]];
                int minX = static_cast<int>((std::min)({v0.pos.x, v1.pos.x, v2.pos.x}));
                int maxX = static_cast<int>((std::max)({v0.pos.x, v1.pos.x, v2.pos.x}));
                int minY = static_cast<int>((std::min)({v0.pos.y, v1.pos.y, v2.pos.y}));
                int maxY = static_cast<int>((std::max)({v0.pos.y, v1.pos.y, v2.pos.y}));
                minX = (std::max)(0, minX);
                minY = (std::max)(0, minY);
                maxX = (std::min)(width - 1, maxX);
                maxY = (std::min)(height - 1, maxY);
                const uint32_t col = v0.col;
                const uint8_t r = static_cast<uint8_t>(col & 0xFF);
                const uint8_t g = static_cast<uint8_t>((col >> 8) & 0xFF);
                const uint8_t b = static_cast<uint8_t>((col >> 16) & 0xFF);
                for (int y = minY; y <= maxY; ++y) {
                    const int bmpRow = height - 1 - y;
                    uint8_t* rowPtr = pixels.data() + static_cast<size_t>(bmpRow) * static_cast<size_t>(rowStride);
                    for (int x = minX; x <= maxX; ++x) {
                        rowPtr[x * 3 + 0] = b;
                        rowPtr[x * 3 + 1] = g;
                        rowPtr[x * 3 + 2] = r;
                    }
                }
            }
        }
    }

    const uint32_t imageSize = static_cast<uint32_t>(pixels.size());
    const uint32_t fileSize = 54u + imageSize;
    uint8_t header[54]{};
    header[0] = 'B';
    header[1] = 'M';
    header[2] = static_cast<uint8_t>(fileSize & 0xFF);
    header[3] = static_cast<uint8_t>((fileSize >> 8) & 0xFF);
    header[4] = static_cast<uint8_t>((fileSize >> 16) & 0xFF);
    header[5] = static_cast<uint8_t>((fileSize >> 24) & 0xFF);
    header[10] = 54;
    header[14] = 40;
    header[18] = static_cast<uint8_t>(width & 0xFF);
    header[19] = static_cast<uint8_t>((width >> 8) & 0xFF);
    header[20] = static_cast<uint8_t>((width >> 16) & 0xFF);
    header[21] = static_cast<uint8_t>((width >> 24) & 0xFF);
    header[22] = static_cast<uint8_t>(height & 0xFF);
    header[23] = static_cast<uint8_t>((height >> 8) & 0xFF);
    header[24] = static_cast<uint8_t>((height >> 16) & 0xFF);
    header[25] = static_cast<uint8_t>((height >> 24) & 0xFF);
    header[26] = 1;
    header[28] = 24;

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.good()) {
        if (error) *error = "Unable to open output BMP path";
        return false;
    }
    out.write(reinterpret_cast<const char*>(header), sizeof(header));
    out.write(reinterpret_cast<const char*>(pixels.data()), static_cast<std::streamsize>(pixels.size()));
    if (!out.good()) {
        if (error) *error = "Failed writing BMP pixels";
        return false;
    }
    return true;
}

} // namespace ds::test
