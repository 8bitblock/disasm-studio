//
// main.cpp
// Win32 + DirectX 11 host for the ImGui-based disassembler workbench.
// Based on the canonical Dear ImGui example_win32_directx11 backend, with
// docking + 3D-accelerated (hardware) rendering enabled.
//
#include "App.h"
#include "Ui/Fonts.h"
#include "resource.h"

#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"

#include <d3d11.h>
#include <dwmapi.h>
#include <windows.h>
#include <windowsx.h>
#include <shellapi.h>
#include <algorithm>
#include <exception>
#include <fstream>
#include <stdexcept>
#include <string>
#include <tchar.h>
#include <utility>
#include <vector>

// --- Direct3D 11 globals -----------------------------------------------------
static ID3D11Device*           g_pd3dDevice          = nullptr;
static ID3D11DeviceContext*    g_pd3dDeviceContext   = nullptr;
static IDXGISwapChain*         g_pSwapChain          = nullptr;
static bool                    g_SwapChainOccluded   = false;
static UINT                    g_ResizeWidth = 0, g_ResizeHeight = 0;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
static HWND                    g_MainWindow            = nullptr;
static ds::App*                g_App                   = nullptr;

// Keep DWM's shadow/system integration aligned with the Midnight shell. The
// visible title row is rendered by App, but the window retains the ordinary
// overlapped styles so Windows still owns snap, minimize/maximize and Alt+Space.
// The attribute is supported by current Windows 10/11 builds; the older value
// is retained as a best-effort fallback for early Windows 10 runtimes.
static void ApplyNativeWindowChrome(HWND hwnd) {
    if (!hwnd) return;
    BOOL dark = TRUE;
    constexpr DWORD kImmersiveDarkMode = 20;
    constexpr DWORD kImmersiveDarkModeLegacy = 19;
    if (FAILED(::DwmSetWindowAttribute(hwnd, kImmersiveDarkMode,
                                       &dark, sizeof(dark))))
        (void)::DwmSetWindowAttribute(hwnd, kImmersiveDarkModeLegacy,
                                      &dark, sizeof(dark));
}
// WndProc and the render loop run on the same UI thread. WM_DPICHANGED stores
// only the newest requested DPI here; ImGui/font/DX11 work happens later,
// between frames, after the message queue has drained.
static constexpr UINT          kDefaultDpi = 96;
static UINT                    g_AppliedDpi = kDefaultDpi;
static int                     g_AppliedZoomPercent = 100;
static UINT                    g_PendingDpi = 0;
static bool                    g_CloseRequested = false;
// Separate from g_AppliedDpi: a failed B-scale rebuild has already destroyed
// the prior A-scale texture even though A remains the last successfully applied
// DPI. Equality is only a safe fast path while these resources are valid.
static bool                    g_DpiResourcesValid = true;

bool CreateDeviceD3D(HWND hWnd);
void CleanupDeviceD3D();
bool CreateRenderTarget();
void CleanupRenderTarget();
bool ApplyPendingDpiChange();
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

// ImGui's Win32 backend message handler.
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

// CommandLineToArgvW preserves quoted paths and non-ASCII characters. The rest
// of the application uses UTF-8 paths, matching the Win32 file-dialog bridge in
// App.cpp, so convert exactly once at the process boundary.
static std::string Utf8FromWide(const wchar_t* text) {
    if (!text || !*text) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
                                  nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out((size_t)n, '\0');
    if (!::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
                               out.data(), n, nullptr, nullptr))
        return {};
    out.pop_back();   // drop the converted NUL terminator
    return out;
}

static std::wstring WideFromUtf8(const std::string& text) {
    if (text.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                        text.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    if (!::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                text.c_str(), -1, out.data(), n))
        return {};
    out.pop_back();
    return out;
}

static int RunApplication(HINSTANCE hInstance) {
    std::vector<std::string> startupPaths;
    size_t omittedStartupPaths = 0;
    int argc = 0;
    if (wchar_t** argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i) {
            if (startupPaths.size() == ds::DocumentManager::kMaxDocuments) {
                ++omittedStartupPaths;
                continue;
            }
            auto path = Utf8FromWide(argv[i]);
            if (path.empty()) ++omittedStartupPaths;
            else startupPaths.push_back(std::move(path));
        }
        ::LocalFree(argv);
    }

    // Per-monitor DPI awareness BEFORE any window exists, so Windows hands us
    // real pixels (no blurry bitmap upscaling) on HiDPI/4K displays. We then
    // scale fonts + style by the window's DPI ourselves for a crisp UI.
    ImGui_ImplWin32_EnableDpiAwareness();

    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L,
                       hInstance, nullptr, nullptr,
                       (HBRUSH)::GetStockObject(BLACK_BRUSH), nullptr,
                       L"DisasmStudioWnd", nullptr };
    // Application icon (embedded via app.rc): large for alt-tab/taskbar, small
    // for the window caption. Loaded from the multi-resolution app.ico.
    wc.hIcon   = (HICON)::LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON,
                                     0, 0, LR_DEFAULTSIZE | LR_SHARED);
    wc.hIconSm = (HICON)::LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON,
                                     ::GetSystemMetrics(SM_CXSMICON),
                                     ::GetSystemMetrics(SM_CYSMICON), LR_SHARED);
    if (!::RegisterClassExW(&wc)) {
        ::MessageBoxW(nullptr, L"Could not register the DisasmStudio window class.",
                      L"DisasmStudio startup failed", MB_OK | MB_ICONERROR);
        return 1;
    }
    HWND hwnd = ::CreateWindowW(wc.lpszClassName, L"DisasmStudio",
                                WS_OVERLAPPEDWINDOW, 100, 100, 1600, 960,
                                nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) {
        ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
        ::MessageBoxW(nullptr, L"Could not create the DisasmStudio window.",
                      L"DisasmStudio startup failed", MB_OK | MB_ICONERROR);
        return 1;
    }
    g_MainWindow = hwnd;
    ApplyNativeWindowChrome(hwnd);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        g_MainWindow = nullptr;
        ::DestroyWindow(hwnd);
        ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ::ShowWindow(hwnd, SW_SHOWMAXIMIZED);
    ::UpdateWindow(hwnd);

    // --- ImGui setup ---
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    // Browser-style single main window. The CFG and pseudocode sub-views can still
    // be popped into their own OS tool windows, so enable multi-viewport. The fixed
    // workbench deliberately does not enable ImGui docking.
    io.ConfigFlags |= ImGuiConfigFlags_ViewportsEnable;
    // Let ImGui preserve logical window/layout sizes when viewport DPI changes.
    // Fonts are deliberately not bitmap-scaled by ImGui: the host rebuilds a
    // crisp atlas at the destination monitor's native DPI instead.
    io.ConfigFlags |= ImGuiConfigFlags_DpiEnableScaleViewports;
    io.ConfigViewportsNoTaskBarIcon = true;   // popped panels are tools, not separate apps

    // Persist the panel layout across sessions in %APPDATA%\DisasmStudio\imgui.ini.
    // ImGui stores the pointer (not a copy), so the path must outlive the context —
    // a function-local static is fine for the program's lifetime.
    static std::string iniPath;
    {
        char appdata[MAX_PATH] = {0};
        if (GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata))) {
            std::string dir = std::string(appdata) + "\\DisasmStudio";
            CreateDirectoryA(dir.c_str(), nullptr);
            iniPath = dir + "\\imgui.ini";
            io.IniFilename = iniPath.c_str();
        } else {
            io.IniFilename = nullptr;   // no APPDATA: don't persist
        }
    }

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable) {
        style.WindowRounding = 0.0f;
        style.Colors[ImGuiCol_WindowBg].w = 1.0f;
    }

    if (!ImGui_ImplWin32_Init(hwnd))
        throw std::runtime_error("Dear ImGui Win32 backend initialization failed");
    if (!ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext))
        throw std::runtime_error("Dear ImGui DirectX 11 backend initialization failed");

    // DPI scale for the display this window opened on. Fonts are loaded at the
    // scaled pixel size (so glyphs are crisp, not stretched) and the style metrics
    // are scaled to match via theme::SetUiScale (consumed when the theme applies).
    const float dpi = ImGui_ImplWin32_GetDpiScaleForHwnd(hwnd);
    ds::theme::SetUiScale(dpi);
    g_AppliedDpi = static_cast<UINT>(ds::theme::UiScale() * kDefaultDpi + 0.5f);
    g_PendingDpi = 0; // a pre-init notification is already reflected by the HWND

    // UI + mono faces, with the Segoe MDL2 icon font merged in (see Fonts.cpp).
    ds::ui::LoadFonts(ds::theme::UiScale());

    // The shell stages all supplied files through its bounded asynchronous
    // loader and the existing loss-preventing document transition barrier.
    ds::App app;
    app.queueOpenFiles(std::move(startupPaths), omittedStartupPaths);
    g_App = &app;
    ::DragAcceptFiles(hwnd, TRUE);

    bool running = true;
    bool graphicsUnavailable = false;
    bool graphicsFailurePrompted = false;
    const wchar_t* graphicsFailure = L"Rendering is unavailable.";
    auto beginGraphicsShutdown = [&](const wchar_t* reason) {
        if (graphicsUnavailable) return;
        graphicsUnavailable = true;
        graphicsFailure = reason;
        graphicsFailurePrompted = false;
        std::wstring message = reason;
        message += L"\n\nRendering has stopped. DisasmStudio will finish accepted file writes, "
                   L"detach the debugger and save the current document before closing. "
                   L"If any step needs attention, the application will stay open and show the reason.";
        ::MessageBoxW(hwnd, message.c_str(), L"DisasmStudio graphics error",
                      MB_OK | MB_ICONERROR);
        app.requestExit();
    };
    // Idle throttle: when nothing is animating, block waiting for input instead of
    // spinning the GPU at vsync. `framesToRender` keeps a short burst of frames going
    // after any activity so ImGui animations (fades, scrolls) settle, and the finite
    // wait timeout is a backstop so any missed wake (e.g. a late analysis result)
    // self-corrects within a quarter second.
    int framesToRender = 4;
    while (running) {
        // Sleep until an input message arrives (or the fallback elapses) only when
        // fully idle: no queued frames and nothing the app wants animated.
        if (!graphicsUnavailable && framesToRender <= 0 && !app.wantsContinuousRedraw())
            ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);

        MSG msg;
        bool gotMsg = false;
        while (::PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            ::TranslateMessage(&msg);
            ::DispatchMessage(&msg);
            if (msg.message == WM_QUIT) running = false;
            gotMsg = true;
        }
        if (g_CloseRequested) {
            g_CloseRequested = false;
            graphicsFailurePrompted = false;
            app.requestExit();
            framesToRender = 4;
        }
        if (!running) break;
        if (gotMsg) framesToRender = 4;   // keep rendering briefly after any input

        // Cleanup and file completions must advance even when rendering is
        // occluded or unavailable. Only App can authorize final teardown.
        if (graphicsUnavailable || app.exitPending())
            app.pollExitWithoutRendering();
        if (app.wantsExit()) break;
        if (graphicsUnavailable) {
            if (!app.exitPending() && !graphicsFailurePrompted) {
                std::wstring message = graphicsFailure;
                message += L"\n\nClosing has stopped because cleanup or document saving "
                           L"still needs attention:\n\n";
                const std::wstring reason = WideFromUtf8(app.exitFailureReason());
                message += reason.empty() ? L"The current document or debugger session needs attention." : reason;
                message += L"\n\nRetry attempts a safe close again. Cancel keeps the application "
                           L"and its retained session open without rendering. Use the window's Close "
                           L"command to retry later.";
                graphicsFailurePrompted = true;
                if (::MessageBoxW(hwnd, message.c_str(), L"DisasmStudio could not close",
                                    MB_RETRYCANCEL | MB_ICONERROR | MB_DEFBUTTON2) == IDRETRY) {
                    graphicsFailurePrompted = false;
                    app.requestExit();
                }
            }
            if (app.wantsExit()) break;
            ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);
            continue;
        }

        // WM_DPICHANGED may arrive in a burst while the window crosses monitor
        // boundaries. Consume only the latest value, outside any ImGui frame,
        // and rebuild the atlas + its DX11 texture as one operation.
        if (ApplyPendingDpiChange()) framesToRender = 4;
        if (!g_DpiResourcesValid) {
            // Device-object creation failed. Rendering with the atlas texture
            // absent is unsafe, so keep pumping messages and retry at a bounded
            // rate. A newer WM_DPICHANGED replaces the queued DPI naturally.
            ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);
            continue;
        }

        // Skip rendering when minimized/occluded to save GPU.
        if (g_SwapChainOccluded) {
            const HRESULT visibility = g_pSwapChain->Present(0, DXGI_PRESENT_TEST);
            if (visibility == DXGI_STATUS_OCCLUDED) {
                ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 100, QS_ALLINPUT);
                continue;
            }
            if (FAILED(visibility)) {
                beginGraphicsShutdown(L"The Direct3D display check failed. The graphics device may have been removed or reset.");
                continue;
            }
        }
        g_SwapChainOccluded = false;

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            HRESULT hr = g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            // Do not recreate or use resources from a failed swap chain. Keep
            // native message handling and App's safe-close boundary alive.
            if (FAILED(hr) || !CreateRenderTarget()) {
                beginGraphicsShutdown(L"The Direct3D swap chain could not be resized. The graphics device may have been removed or reset.");
                continue;
            }
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        app.render();
        ImGui::Render();
        if (app.wantsExit()) break;
        // Skip the main target when it is unavailable (e.g. a failed ResizeBuffers on
        // device-removed) so we never bind/clear a null render-target view.
        if (g_mainRenderTargetView) {
            const ImVec4 clear = ds::theme::col::windowBg();   // match the active theme (incl. Light)
            const float c[4] = { clear.x * clear.w, clear.y * clear.w, clear.z * clear.w, clear.w };
            g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
            g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, c);
            ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        }

        if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable) {
            ImGui::UpdatePlatformWindows();
            ImGui::RenderPlatformWindowsDefault();
        }

        HRESULT hr = g_pSwapChain->Present(1, 0); // vsync on
        g_SwapChainOccluded = (hr == DXGI_STATUS_OCCLUDED);
        if (FAILED(hr) && hr != DXGI_STATUS_OCCLUDED) {
            beginGraphicsShutdown(L"The Direct3D device could not present the frame. It may have been removed or reset.");
        }

        // Decide whether to keep rendering: stay at full rate while the app wants
        // animation (background work / debugging) or the user is mid-interaction
        // (an active widget, text input, or a held mouse button — these can animate
        // without generating new window messages); otherwise spend down the burst.
        if (app.wantsContinuousRedraw() || ImGui::IsAnyItemActive() || io.WantTextInput ||
            ImGui::IsMouseDown(ImGuiMouseButton_Left))
            framesToRender = 4;
        else if (framesToRender > 0)
            --framesToRender;
    }

    // Flush the panel layout now: ImGui's ~5 s autosave timer may not have fired for a
    // change made just before exit, and DestroyContext() does not save.
    if (io.IniFilename) ImGui::SaveIniSettingsToDisk(io.IniFilename);

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    g_App = nullptr;
    ::DestroyWindow(hwnd);
    g_MainWindow = nullptr;
    ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 0;
}

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int) {
    try {
        return RunApplication(hInstance);
    } catch (const std::exception& exception) {
        std::string message = "DisasmStudio encountered an unrecoverable error and must close.\n\n";
        message += exception.what();
        ::MessageBoxA(nullptr, message.c_str(), "DisasmStudio fatal error", MB_OK | MB_ICONERROR);
    } catch (...) {
        ::MessageBoxW(nullptr,
                      L"DisasmStudio encountered an unknown unrecoverable error and must close.",
                      L"DisasmStudio fatal error", MB_OK | MB_ICONERROR);
    }
    return 1;
}

// --- D3D helpers -------------------------------------------------------------
bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount        = 2;
    sd.BufferDesc.Width   = 0;
    sd.BufferDesc.Height  = 0;
    sd.BufferDesc.Format  = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator   = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags              = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage        = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow       = hWnd;
    sd.SampleDesc.Count   = 1;
    sd.Windowed           = TRUE;
    sd.SwapEffect         = DXGI_SWAP_EFFECT_DISCARD;

    UINT flags = 0;
#ifdef _DEBUG
    flags |= D3D11_CREATE_DEVICE_DEBUG;
#endif
    D3D_FEATURE_LEVEL fl;
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };

    // Prefer a hardware (GPU) device for 3D acceleration; fall back to WARP.
    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags, levels, 2,
        D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &fl, &g_pd3dDeviceContext);
    if (hr == DXGI_ERROR_UNSUPPORTED) {
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags, levels, 2,
            D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &fl, &g_pd3dDeviceContext);
    }
    if (hr != S_OK) return false;
    if (!CreateRenderTarget()) {
        CleanupDeviceD3D();
        return false;
    }
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain)        { g_pSwapChain->Release();        g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice)        { g_pd3dDevice->Release();        g_pd3dDevice = nullptr; }
}

bool CreateRenderTarget() {
    CleanupRenderTarget();
    if (!g_pSwapChain || !g_pd3dDevice) return false;
    ID3D11Texture2D* back = nullptr;
    HRESULT hr = g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&back));
    if (FAILED(hr) || !back) return false;
    hr = g_pd3dDevice->CreateRenderTargetView(back, nullptr, &g_mainRenderTargetView);
    back->Release();
    if (FAILED(hr)) g_mainRenderTargetView = nullptr;
    return SUCCEEDED(hr) && g_mainRenderTargetView != nullptr;
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = nullptr; }
}

bool ApplyPendingDpiChange() {
    const UINT nextDpi = g_PendingDpi ? g_PendingDpi : g_AppliedDpi;
    const int nextZoom = ds::theme::UiZoomPercent();
    if (nextDpi == g_AppliedDpi && nextZoom == g_AppliedZoomPercent &&
        g_DpiResourcesValid) {
        g_PendingDpi = 0;
        return false;
    }

    const float requestedScale = static_cast<float>(nextDpi) /
                                 static_cast<float>(kDefaultDpi) *
                                 (static_cast<float>(nextZoom) / 100.0f);

    // The font atlas owns the ImFont pointers used throughout the UI. Invalidate
    // the old GPU texture before clearing/loading the atlas.
    g_DpiResourcesValid = false;
    ImGui_ImplDX11_InvalidateDeviceObjects();
    ds::ui::LoadFonts(requestedScale);

    // ApplyTheme derives every metric from an unscaled baseline and retains the
    // active palette + density. Repeated A->B->A monitor moves therefore return
    // to exactly the original style instead of multiplying previous metrics.
    ds::theme::SetUiScale(requestedScale);
    ds::theme::ApplyTheme();

    // Explicitly create the replacement texture before the next DX11 NewFrame.
    // On failure, clean up any partially-created backend objects and retain the
    // queued DPI. The render loop suppresses drawing and retries after 250 ms.
    if (!ImGui_ImplDX11_CreateDeviceObjects()) {
        ImGui_ImplDX11_InvalidateDeviceObjects();
        return false;
    }

    g_AppliedDpi = nextDpi;
    g_AppliedZoomPercent = nextZoom;
    g_PendingDpi = 0;
    g_DpiResourcesValid = true;
    return true;
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    // Always give the backend the notification (it updates viewport/monitor
    // bookkeeping), but do not let an early return swallow our main-window DPI
    // handling. No ImGui or DX11 objects are mutated in this callback.
    const LRESULT imguiResult = ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam);
    if (msg == WM_DPICHANGED) {
        const UINT dpiX = LOWORD(wParam);
        const UINT dpiY = HIWORD(wParam);
        const UINT nextDpi = dpiY ? dpiY : dpiX;
        if (nextDpi) g_PendingDpi = nextDpi; // last notification wins

        // Windows computes this rectangle so the window keeps the same logical
        // size on the destination monitor. Applying it in WndProc is the
        // documented WM_DPICHANGED contract; expensive resource work is queued.
        const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
        if (suggested && suggested->right > suggested->left &&
            suggested->bottom > suggested->top) {
            ::SetWindowPos(hWnd, nullptr, suggested->left, suggested->top,
                           suggested->right - suggested->left,
                           suggested->bottom - suggested->top,
                           SWP_NOZORDER | SWP_NOACTIVATE);
        }
        return 0;
    }
    switch (msg) {
        case WM_DROPFILES: {
            const HDROP drop = reinterpret_cast<HDROP>(wParam);
            struct FinishDrop { HDROP value; ~FinishDrop() { ::DragFinish(value); } } finish{drop};
            std::vector<std::string> paths;
            const UINT count = ::DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            size_t omitted = 0;
            const UINT take = (std::min)(count,
                static_cast<UINT>(ds::DocumentManager::kMaxDocuments));
            omitted = count - take;
            for (UINT i = 0; i < take; ++i) {
                const UINT length = ::DragQueryFileW(drop, i, nullptr, 0);
                if (!length || length >= 32768) { ++omitted; continue; }
                std::vector<wchar_t> path(length + 1, L'\0');
                if (::DragQueryFileW(drop, i, path.data(), length + 1) != length) {
                    ++omitted;
                    continue;
                }
                auto converted = Utf8FromWide(path.data());
                if (converted.empty()) ++omitted;
                else paths.push_back(std::move(converted));
            }
            if (g_App) g_App->queueOpenFiles(std::move(paths), omitted);
            return 0;
        }
        case WM_NCCALCSIZE: {
            // Retain WS_OVERLAPPEDWINDOW (and therefore native snap/system
            // semantics), but give the client the former caption/frame area so
            // App's first band is the one and only visible title/menu row.
            RECT* client = wParam
                ? &reinterpret_cast<NCCALCSIZE_PARAMS*>(lParam)->rgrc[0]
                : reinterpret_cast<RECT*>(lParam);
            const LONG_PTR style = ::GetWindowLongPtrW(hWnd, GWL_STYLE);
            if (client && ((style & WS_MAXIMIZE) || ::IsZoomed(hWnd))) {
                MONITORINFO monitor{sizeof(monitor)};
                if (::GetMonitorInfoW(
                        ::MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST),
                        &monitor))
                    *client = monitor.rcWork;
            }
            return 0;
        }
        case WM_GETMINMAXINFO: {
            // A custom client frame has no native border inset. Constrain a
            // maximized window to this monitor's work area so it neither hides
            // the taskbar nor leaves a resize-frame gutter on another display.
            auto* limits = reinterpret_cast<MINMAXINFO*>(lParam);
            MONITORINFO monitor{sizeof(monitor)};
            if (limits && ::GetMonitorInfoW(
                    ::MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST),
                    &monitor)) {
                limits->ptMaxPosition.x = monitor.rcWork.left - monitor.rcMonitor.left;
                limits->ptMaxPosition.y = monitor.rcWork.top - monitor.rcMonitor.top;
                limits->ptMaxSize.x = monitor.rcWork.right - monitor.rcWork.left;
                limits->ptMaxSize.y = monitor.rcWork.bottom - monitor.rcWork.top;

                // Below this logical size the fixed three-band workbench chrome
                // stops being useful. Scale the floor with the window DPI, but
                // never demand more space than the current monitor can provide.
                UINT dpi = ::GetDpiForWindow(hWnd);
                if (!dpi) dpi = 96;
                const LONG preferredMinW = ::MulDiv(760, static_cast<int>(dpi), 96);
                const LONG preferredMinH = ::MulDiv(520, static_cast<int>(dpi), 96);
                limits->ptMinTrackSize.x = (std::min)(limits->ptMaxSize.x,
                                                       preferredMinW);
                limits->ptMinTrackSize.y = (std::min)(limits->ptMaxSize.y,
                                                       preferredMinH);
            }
            return 0;
        }
        case WM_NCHITTEST: {
            // Recreate only the native resize hit zones. Everything else stays
            // client input except the deliberately empty menu-to-caption gap,
            // which App publishes in screen pixels once the row is laid out.
            const POINT point{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            RECT window{};
            if (!::IsZoomed(hWnd) && ::GetWindowRect(hWnd, &window)) {
                const UINT dpi = ::GetDpiForWindow(hWnd);
                const int pad = ::GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
                const int frameX = ::GetSystemMetricsForDpi(SM_CXFRAME, dpi) + pad;
                const int frameY = ::GetSystemMetricsForDpi(SM_CYFRAME, dpi) + pad;
                const bool left = point.x >= window.left &&
                                  point.x < window.left + frameX;
                const bool right = point.x < window.right &&
                                   point.x >= window.right - frameX;
                const bool top = point.y >= window.top &&
                                 point.y < window.top + frameY;
                const bool bottom = point.y < window.bottom &&
                                    point.y >= window.bottom - frameY;
                if (top && left) return HTTOPLEFT;
                if (top && right) return HTTOPRIGHT;
                if (bottom && left) return HTBOTTOMLEFT;
                if (bottom && right) return HTBOTTOMRIGHT;
                if (left) return HTLEFT;
                if (right) return HTRIGHT;
                if (top) return HTTOP;
                if (bottom) return HTBOTTOM;
            }
            if (g_App && g_App->mainTitleBarDragHit(point.x, point.y))
                return HTCAPTION;
            return HTCLIENT;
        }
    }
    if (imguiResult)
        return true;
    switch (msg) {
        case WM_CLOSE:
            // Defer close to App so an atomic project-save failure can be shown
            // and the window can remain open with all in-memory edits intact.
            g_CloseRequested = true;
            return 0;
        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) return 0;
            g_ResizeWidth  = (UINT)LOWORD(lParam);
            g_ResizeHeight = (UINT)HIWORD(lParam);
            return 0;
        case WM_SYSCOMMAND:
            // Suppress the obsolete bare-Alt native menu activation, but keep
            // Alt+Space so the standard move/size/min/max/close menu remains.
            if ((wParam & 0xfff0) == SC_KEYMENU && lParam == 0) return 0;
            break;
        case WM_DESTROY:
            ::PostQuitMessage(0);
            return 0;
    }
    return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}
