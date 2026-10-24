#pragma once
#include "JavaScriptSource.h"
namespace ds {
JavaScriptSourceResult TranslateJavaScriptAst(std::string_view source, const JavaScriptSourceOptions& options);
}
