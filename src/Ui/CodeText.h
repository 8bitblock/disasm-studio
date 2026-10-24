#pragma once
#include "../Core/CodeSyntaxHighlight.h"
#include "Theme.h"
#include "imgui.h"
#include <span>

namespace ds::ui {

inline ImU32 CodeTokenColor(CodeTokenKind kind) {
    switch (kind) {
    case CodeTokenKind::Keyword: return ImGui::GetColorU32(theme::col::branchText());
    case CodeTokenKind::String: return ImGui::GetColorU32(theme::col::stringText());
    case CodeTokenKind::Number: return ImGui::GetColorU32(theme::col::numberText());
    case CodeTokenKind::Comment: return ImGui::GetColorU32(theme::col::commentText());
    case CodeTokenKind::Function: return ImGui::GetColorU32(theme::col::callText());
    case CodeTokenKind::Operator: return ImGui::GetColorU32(theme::col::instructionText());
    }
    return ImGui::GetColorU32(theme::col::readingText());
}

// Draw one already-clipped visual row from unchanged text. Byte spans can cross
// rows: only their visible intersections are submitted. Uses the current font
// and theme; never scans the full document during rendering.
inline void DrawCodeText(ImDrawList* draw, ImVec2 at, std::string_view text,
                         size_t begin, size_t length, std::span<const CodeTokenSpan> spans,
                         ImU32 defaultColor = 0) {
    if (!draw || begin >= text.size() || !length) return;
    if (!defaultColor) defaultColor = ImGui::GetColorU32(theme::col::readingText());
    const size_t end = begin + (std::min)(length, text.size() - begin);
    auto token = std::lower_bound(spans.begin(), spans.end(), begin, [](const CodeTokenSpan& span, size_t byte) {
        return static_cast<size_t>(span.start) + span.length <= byte;
    });
    ImFont* font = ImGui::GetFont();
    const float fontSize = ImGui::GetFontSize();
    auto segment = [&](size_t first, size_t last, ImU32 color) {
        if (last <= first) return;
        const char* start = text.data() + first;
        const char* finish = text.data() + last;
        draw->AddText(font, fontSize, at, color, start, finish);
        at.x += font->CalcTextSizeA(fontSize, (std::numeric_limits<float>::max)(), 0, start, finish).x;
    };
    size_t cursor = begin;
    while (token != spans.end() && token->start < end) {
        const size_t first = (std::max)(cursor, static_cast<size_t>(token->start));
        const size_t last = (std::min)(end, static_cast<size_t>(token->start) + token->length);
        segment(cursor, first, defaultColor);
        segment(first, last, CodeTokenColor(token->kind));
        cursor = (std::max)(cursor, last);
        ++token;
    }
    segment(cursor, end, defaultColor);
}

} // namespace ds::ui
