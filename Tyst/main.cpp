#include <windows.h>
#include <string>
#include <iostream>
#include <sodium.h>
#include <vector>
#include <wincrypt.h>
#include <bcrypt.h>
#include <map>
#include <cstring>
#include <CommCtrl.h>
#include <UIAutomation.h>
#include <wrl/client.h>
#include <dwmapi.h>
#include <d2d1.h>
#include <dwrite.h>
#include <thread>
#include <atomic>
#include <mutex>
#include <cmath>
#include <algorithm>
#include "resource.h"

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "Comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")

template <class T> using ComPtr = Microsoft::WRL::ComPtr<T>;

#pragma region vars

// Config / constants

const std::string PREFIX = "SHHH#:";

// Global state (app)

bool g_enabled = true;
bool internal_change = false;

bool sidebar_open = false;
int sidebar_width = 200;

bool copy_hover = false;

int sidebar_scroll = 0;
int sidebar_content_height = 0;


// Windows / handles

HWND main_hwnd = nullptr;
HWND overlay_hwnd = nullptr;
HWND active_edit = nullptr;
HWND tooltip_hwnd = nullptr;

// Clipboard state

std::string last_clipboard_text;

// Crypto / identity

unsigned char MY_PUBLIC_KEY[crypto_box_PUBLICKEYBYTES];
unsigned char MY_SECRET_KEY[crypto_box_SECRETKEYBYTES];

std::vector<unsigned char> current_target;
bool has_target = false;

// Peer state

struct PeerInfo {
    std::string pubkey;
    std::wstring nickname;
};

std::map<std::string, PeerInfo> known_peers;
std::map<std::string, HWND> peer_edits;
std::map<std::string, HWND> peer_labels;

std::wstring instance_id;
std::string active_peer_key;

// Unknown key waiting for the user to accept or reject it
const UINT WM_TYST_NEW_PEER = WM_APP + 1;
std::string pending_peer_key;

// Text copied with no contact selected, waiting for the user to accept the person on screen
const UINT WM_TYST_SUGGEST_PEER = WM_APP + 3;
std::string suggested_peer_key;
std::string suggested_text;
HWND suggested_app = nullptr;
bool suggested_others = false;  // more than one person was on screen
std::string declined_peer_key;  // don't ask about the same person on every copy

// Overlay state

DWORD copy_feedback_time = 0;

const int OVERLAY_HOTKEY_ID = 1;
const int OVERLAY_TEXT_WIDTH = 380;
const int OVERLAY_PAD_X = 12;
const int OVERLAY_PAD_Y = 10;
const wchar_t OVERLAY_HINT[] = L"Click or press Esc to close";
bool overlay_active = false;
bool overlay_is_decrypted = false;

struct TextSegment {
    std::wstring text;
    bool red; // not encrypted, or a warning
};

std::vector<TextSegment> overlay_segments;

enum class DecryptResultType {
    Message,
    Error
};

struct DecryptResult {
    DecryptResultType type;
    std::string text;
};

// Screen mode state. The reader thread only finds text; decrypting and drawing stay on the UI thread.

const UINT WM_TYST_SCREEN = WM_APP + 2;

struct ScreenHit {
    RECT rect;          // where the text is on screen
    RECT window;        // the window it belongs to, labels never extend past it
    std::wstring text;
    HWND app = nullptr;
    bool tyst_in_front = false; // labels must go below Tyst's own window

    // colors of the original text, if the app reports them
    bool has_colors = false;
    COLORREF back = 0;
    COLORREF fore = 0;

    bool operator==(const ScreenHit& o) const {
        return EqualRect(&rect, &o.rect) && EqualRect(&window, &o.window) && text == o.text &&
            app == o.app && tyst_in_front == o.tyst_in_front &&
            has_colors == o.has_colors && back == o.back && fore == o.fore;
    }
};

std::atomic<bool> screen_mode{ false };
std::atomic<bool> screen_thread_running{ false };
HANDLE screen_wake = nullptr;

std::mutex screen_mutex;
std::vector<ScreenHit> screen_hits; // guarded by screen_mutex

// Screen text already decrypted, so scrolling doesn't decrypt it again. UI thread only.
struct TextRange {
    int start = 0;
    int end = 0;

    bool operator==(const TextRange& o) const { return start == o.start && end == o.end; }
};

struct ScreenText {
    bool opened = false;
    bool unknown = false; // from someone who is not a contact
    std::wstring text;
    std::vector<std::string> peers; // who the messages are from or to
    std::vector<TextRange> cleartext;
};

const size_t MAX_SCREEN_TEXTS = 200;
std::map<std::wstring, ScreenText> screen_texts;

// Encrypt on Enter. While the box being typed in belongs to a chat with encrypted messages on
// screen, Tyst claims the Enter key, replaces the text with its encrypted form and only then
// presses Enter itself.

const UINT WM_TYST_RELEASE_ENTER = WM_APP + 4;
const UINT WM_TYST_ENTER_DONE = WM_APP + 5;
const UINT WM_TYST_CONFIRM_CHAT = WM_APP + 6;
const int ENTER_HOTKEY_ID = 2;
const int CTRL_ENTER_HOTKEY_ID = 3; // sends too in many apps
const UINT_PTR ENTER_TIMER_ID = 5;

struct ComposeBox {
    HWND app = nullptr; // null if the focus is not in a suitable text box
    RECT rect{};
    std::wstring title; // of the window, often names the chat

    bool operator==(const ComposeBox& o) const {
        return app == o.app && EqualRect(&rect, &o.rect) && title == o.title;
    }
};

// Who an encrypted chat was with, so scrolling its messages away doesn't turn encryption off
struct SeenChat {
    std::string peer;
    std::wstring title;
};

enum class EnterResult { Sent, Busy, Changed, Unreadable, Mixed, NotConfirmed };

std::atomic<bool> enter_mode{ false };
ComposeBox screen_compose;          // guarded by screen_mutex
bool enter_claimed = false;
bool enter_sending = false;
HWND enter_app = nullptr;
std::string enter_peer;
std::wstring enter_title;
bool enter_confirm = false;             // can't tell who is in this chat, so ask first
ULONGLONG enter_box_seen = 0;
std::map<HWND, SeenChat> seen_chats;
std::map<HWND, std::wstring> plain_chats; // where the user chose normal text
std::thread enter_thread;
std::atomic<DWORD> own_clipboard_change{ 0 }; // clipboard changes up to this one were made by Tyst

// UI / interaction

RECT toggle_rect = { 150, 55, 200, 75 };
RECT status_rect = { 40, 50, 140, 80 };
RECT screen_rect = { 145, 55, 250, 77 };
RECT copykey_rect = { 20, 110, 240, 140 };
RECT slider_rect = { 60, 148, 185, 176 };
RECT enter_rect = { 20, 180, 240, 204 };
const int WINDOW_HEIGHT = 215;

int box_opacity = 100; // percent, of the label box around the text
bool slider_dragging = false;
RECT sidebar_toggle_rect = { 210, 10, 250, 40 };

std::string editing_key;

// GDI / resources

std::map<HWND, HFONT> edit_fonts;
WNDPROC original_edit_proc = nullptr;


#pragma endregion

#pragma region utility_functions
// Utility functions

std::wstring to_wstring(const std::string& str);
std::wstring fingerprint_from_key(const unsigned char* key);

std::string pubkey_to_string(const unsigned char* key) {
    return std::string((const char*)key, crypto_box_PUBLICKEYBYTES);
}

void clamp_sidebar_scroll() {
    int visible_height = WINDOW_HEIGHT;
    int max_scroll = max(0, sidebar_content_height - visible_height + 10);

    if (sidebar_scroll < 0)
        sidebar_scroll = 0;

    if (sidebar_scroll > max_scroll)
        sidebar_scroll = max_scroll;
}

#pragma endregion

#pragma region clipboard_helpers
// clipboard helpers

// Read text from clipboard
std::wstring get_clipboard_text() {
    if (!OpenClipboard(nullptr)) return L"";

    HANDLE hData = GetClipboardData(CF_UNICODETEXT);
    if (!hData) {
        CloseClipboard();
        return L"";
    }

    wchar_t* pszText = static_cast<wchar_t*>(GlobalLock(hData));
    if (!pszText) {
        CloseClipboard();
        return L"";
    }

    std::wstring text(pszText);

    GlobalUnlock(hData);
    CloseClipboard();
    return text;
}


// Write text to clipboard
void set_clipboard_text(const std::wstring& text) {
    for (int i = 0; i < 5; i++) {
        if (OpenClipboard(nullptr)) {

            EmptyClipboard();

            size_t size = (text.size() + 1) * sizeof(wchar_t);

            HGLOBAL hGlob = GlobalAlloc(GMEM_MOVEABLE, size);
            if (!hGlob) {
                CloseClipboard();
                return;
            }

            void* ptr = GlobalLock(hGlob);
            if (!ptr) {
                GlobalFree(hGlob);
                CloseClipboard();
                return;
            }

            memcpy(ptr, text.c_str(), size);
            GlobalUnlock(hGlob);

            SetClipboardData(CF_UNICODETEXT, hGlob);

            CloseClipboard();
            return;
        }

        Sleep(5); // retry
    }
}

#pragma endregion

#pragma region encoding_and_string_conversions
// Encoding o String conversiions

std::string wstring_to_utf8(const std::wstring& wstr) {
    int size_needed = WideCharToMultiByte(
        CP_UTF8, 0,
        wstr.c_str(), -1,
        NULL, 0, NULL, NULL
    );
    if (size_needed <= 0) return "";

    std::string str(size_needed - 1, 0);

    WideCharToMultiByte(
        CP_UTF8, 0,
        wstr.c_str(), -1,
        &str[0], size_needed,
        NULL, NULL
    );


    return str;
}

std::string base32_encode(const unsigned char* data, size_t len) {
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    std::string output;
    output.reserve((len * 8 + 4) / 5);

    uint32_t buffer = 0;
    int bits_left = 0;

    for (size_t i = 0; i < len; i++) {
        buffer <<= 8;
        buffer |= data[i] & 0xFF;
        bits_left += 8;

        while (bits_left >= 5) {
            output += alphabet[(buffer >> (bits_left - 5)) & 0x1F];
            bits_left -= 5;
        }
    }

    if (bits_left > 0) {
        buffer <<= (5 - bits_left);
        output += alphabet[buffer & 0x1F];
    }

    return output;
}

std::wstring utf8_to_wstring(const std::string& str) {
    int size_needed = MultiByteToWideChar(
        CP_UTF8, 0,
        str.c_str(), -1,
        NULL, 0
    );

    std::wstring wstr(size_needed - 1, 0);

    if (size_needed <= 0) return L"";

    MultiByteToWideChar(
        CP_UTF8, 0,
        str.c_str(), -1,
        &wstr[0], size_needed
    );

    return wstr;
}

// Base64 helpers (libsodium etc)

// Encode binary --> base64
std::string base64_encode(const std::vector<unsigned char>& data) {
    size_t encoded_len = sodium_base64_ENCODED_LEN(
        data.size(),
        sodium_base64_VARIANT_URLSAFE_NO_PADDING
    );

    std::vector<char> encoded(encoded_len);

    sodium_bin2base64(
        encoded.data(),
        encoded.size(),
        data.data(),
        data.size(),
        sodium_base64_VARIANT_URLSAFE_NO_PADDING
    );

    return std::string(encoded.data());
}

std::wstring to_wstring(const std::string& str) {
    return utf8_to_wstring(str);
}


std::string base64_encode_ui(const std::vector<unsigned char>& data) {
    size_t len = sodium_base64_ENCODED_LEN(
        data.size(),
        sodium_base64_VARIANT_URLSAFE_NO_PADDING
    );

    std::vector<char> out(len);

    sodium_bin2base64(
        out.data(),
        out.size(),
        data.data(),
        data.size(),
        sodium_base64_VARIANT_URLSAFE_NO_PADDING
    );

    return std::string(out.data());
}

// Decode base64 --> binary
std::vector<unsigned char> base64_decode(const std::string& text) {
    std::vector<unsigned char> decoded(text.size());

    size_t decoded_len;

    if (sodium_base642bin(
        decoded.data(),
        decoded.size(),
        text.c_str(),
        text.size(),
        nullptr,
        &decoded_len,
        nullptr,
        sodium_base64_VARIANT_URLSAFE_NO_PADDING
    ) != 0) {
        return {};
    }

    decoded.resize(decoded_len);
    return decoded;
}

#pragma endregion

#pragma region peer_management
// Peer management

void update_peer_controls(HWND parent) {
    for (auto& [_, hwnd] : peer_edits)
        DestroyWindow(hwnd);
    for (auto& [_, hwnd] : peer_labels)
        DestroyWindow(hwnd);

    peer_edits.clear();
    peer_labels.clear();

    int x_start = 260;
    int y = 30;

    for (auto& [key, peer] : known_peers) {

        std::wstring fp_text =
            L"(" + fingerprint_from_key((const unsigned char*)key.data()) + L")";

        HWND label = CreateWindowEx(
            0,
            L"STATIC",
            fp_text.c_str(),
            WS_CHILD | WS_VISIBLE,
            x_start + 125, y + 2,
            80, 20,
            parent,
            NULL,
            GetModuleHandle(NULL),
            NULL
        );

        peer_labels[key] = label;

        y += 30;
    }
}

void hide_peer_controls() {
    for (auto& [_, hwnd] : peer_edits)
        ShowWindow(hwnd, SW_HIDE);

    for (auto& [_, hwnd] : peer_labels)
        ShowWindow(hwnd, SW_HIDE);
}


void save_peers() {
    screen_texts.clear(); // names or known keys may have changed

    std::vector<unsigned char> raw;

    uint32_t magic = 0x54595354; // "TYST"
    uint32_t version = 1;
    uint32_t count = (uint32_t)known_peers.size();

    // header
    raw.insert(raw.end(), (BYTE*)&magic, (BYTE*)&magic + 4);
    raw.insert(raw.end(), (BYTE*)&version, (BYTE*)&version + 4);
    raw.insert(raw.end(), (BYTE*)&count, (BYTE*)&count + 4);

    for (auto& [key, peer] : known_peers) {

        // pubkey
        raw.insert(raw.end(), key.begin(), key.end());

        // nickname len
        uint16_t len = (uint16_t)peer.nickname.size();
        raw.insert(raw.end(), (BYTE*)&len, (BYTE*)&len + sizeof(len));

        // nickname
        const BYTE* ptr = (BYTE*)peer.nickname.data();
        raw.insert(raw.end(), ptr, ptr + len * sizeof(wchar_t));
    }

    // selected contact, older versions ignore this
    raw.insert(raw.end(), active_peer_key.begin(), active_peer_key.end());

    DATA_BLOB input{};
    input.pbData = raw.data();
    input.cbData = (DWORD)raw.size();

    DATA_BLOB output{};

    if (!CryptProtectData(&input, NULL, NULL, NULL, NULL, 0, &output))
        return;

    FILE* f;
    if (fopen_s(&f, "peers.bin", "wb") != 0) {
        LocalFree(output.pbData);
        return;
    }

    fwrite(output.pbData, 1, output.cbData, f);
    fclose(f);

    LocalFree(output.pbData);
}

bool enter_explained = false; // the Encrypt on Enter popup has been shown

void save_settings() {
    FILE* f;
    if (fopen_s(&f, "settings.txt", "w") != 0) return;

    fprintf(f, "box_opacity=%d\n", box_opacity);
    fprintf(f, "screen_mode=%d\n", screen_mode ? 1 : 0);
    fprintf(f, "enter_mode=%d\n", enter_mode ? 1 : 0);
    fprintf(f, "enter_explained=%d\n", enter_explained ? 1 : 0);
    fclose(f);
}

// Call before the screen thread starts. Settings missing from the file keep their defaults.
void load_settings() {
    FILE* f;
    if (fopen_s(&f, "settings.txt", "r") != 0) return;

    char line[128], name[64];
    int value;
    bool enter = false;

    while (fgets(line, sizeof(line), f)) {
        if (sscanf_s(line, "%63[^=]=%d", name, (unsigned)sizeof(name), &value) != 2) continue;

        std::string key = name;
        if (key == "box_opacity") box_opacity = max(0, min(100, value));
        else if (key == "screen_mode") screen_mode = value != 0;
        else if (key == "enter_mode") enter = value != 0;
        else if (key == "enter_explained") enter_explained = value != 0;
    }
    fclose(f);

    enter_mode = enter && screen_mode; // can't work without it
}

void load_peers() {
    FILE* f;
    if (fopen_s(&f, "peers.bin", "rb") != 0) return;

    fseek(f, 0, SEEK_END);
    size_t size = ftell(f);
    rewind(f);

    std::vector<unsigned char> buffer(size);
    fread(buffer.data(), 1, size, f);
    fclose(f);

    DATA_BLOB input{};
    input.pbData = buffer.data();
    input.cbData = (DWORD)buffer.size();

    DATA_BLOB output{};

    if (!CryptUnprotectData(&input, NULL, NULL, NULL, NULL, 0, &output))
        return;

    size_t offset = 0;

    // read header
    uint32_t magic, version, count;

    memcpy(&magic, output.pbData + offset, 4); offset += 4;
    memcpy(&version, output.pbData + offset, 4); offset += 4;
    memcpy(&count, output.pbData + offset, 4); offset += 4;

    // validate
    if (magic != 0x54595354) {
        LocalFree(output.pbData);
        return;
    }

    // read peers.
    for (uint32_t i = 0; i < count; i++) {

        if (offset + crypto_box_PUBLICKEYBYTES > output.cbData) break;

        PeerInfo peer{};

        peer.pubkey = std::string(
            (char*)output.pbData + offset,
            crypto_box_PUBLICKEYBYTES
        );
        offset += crypto_box_PUBLICKEYBYTES;

        if (offset + sizeof(uint16_t) > output.cbData) break;

        uint16_t len;
        memcpy(&len, output.pbData + offset, sizeof(uint16_t));
        offset += sizeof(uint16_t);

        if (offset + len * sizeof(wchar_t) > output.cbData) break;

        peer.nickname.resize(len);

        if (len > 0) {
            memcpy(&peer.nickname[0], output.pbData + offset, len * sizeof(wchar_t));

            // remove (XXXXXX) if present.
            size_t pos = peer.nickname.find(L" (");
            if (pos != std::wstring::npos) {
                peer.nickname = peer.nickname.substr(0, pos);
            }
        }

        offset += len * sizeof(wchar_t);

        known_peers[peer.pubkey] = peer;
    }

    // continue with the contact that was selected last time
    if (offset + crypto_box_PUBLICKEYBYTES <= output.cbData) {
        std::string key((char*)output.pbData + offset, crypto_box_PUBLICKEYBYTES);

        if (known_peers.count(key)) {
            current_target.assign(key.begin(), key.end());
            has_target = true;
            active_peer_key = key;
        }
    }

    LocalFree(output.pbData);
}

#pragma endregion

#pragma region crypto
// crypto

bool load_identity() {
    FILE* f;
    if (fopen_s(&f, "identity.bin", "rb") != 0) return false;

    fseek(f, 0, SEEK_END);
    size_t size = ftell(f);
    rewind(f);

    if (size == 0) {
        fclose(f);
        return false;
    }

    std::vector<unsigned char> buffer(size);
    fread(buffer.data(), 1, size, f);
    fclose(f);

    DATA_BLOB input{};
    input.pbData = buffer.data();
    input.cbData = (DWORD)buffer.size();

    DATA_BLOB output{};

    if (!CryptUnprotectData(&input, NULL, NULL, NULL, NULL, 0, &output)) {
        return false;
    }

    if (output.cbData != crypto_box_PUBLICKEYBYTES + crypto_box_SECRETKEYBYTES) {
        LocalFree(output.pbData);
        return false;
    }

    memcpy(MY_PUBLIC_KEY, output.pbData, crypto_box_PUBLICKEYBYTES);
    memcpy(MY_SECRET_KEY, output.pbData + crypto_box_PUBLICKEYBYTES, crypto_box_SECRETKEYBYTES);

    LocalFree(output.pbData);
    return true;
}

void save_identity() {
    unsigned char raw[crypto_box_PUBLICKEYBYTES + crypto_box_SECRETKEYBYTES];

    memcpy(raw, MY_PUBLIC_KEY, crypto_box_PUBLICKEYBYTES);
    memcpy(raw + crypto_box_PUBLICKEYBYTES, MY_SECRET_KEY, crypto_box_SECRETKEYBYTES);

    DATA_BLOB input{};
    input.pbData = raw;
    input.cbData = sizeof(raw);

    DATA_BLOB output{};

    if (!CryptProtectData(&input, NULL, NULL, NULL, NULL, 0, &output)) {
        return;
    }

    FILE* f;
    if (fopen_s(&f, "identity.bin", "wb") != 0) {
        LocalFree(output.pbData);
        return;
    }

    fwrite(output.pbData, 1, output.cbData, f);
    fclose(f);

    LocalFree(output.pbData);
}

std::string get_current_target_key() {
    if (current_target.empty()) return "";
    return std::string(
        (char*)current_target.data(),
        crypto_box_PUBLICKEYBYTES
    );
}

// The only place that changes who we encrypt to, so the UI can't disagree with it
void set_active_peer(const std::string& key) {
    bool changed = key != active_peer_key;

    current_target.assign(key.begin(), key.end());
    has_target = true;
    active_peer_key = key;
    declined_peer_key.clear();

    if (changed) save_peers(); // remembered for the next start

    InvalidateRect(main_hwnd, NULL, TRUE);
}

// "Nickname [fingerprint]", or just "[fingerprint]" if unnamed
std::wstring peer_display_name(const std::string& key) {
    std::wstring fp = L"[" + fingerprint_from_key((const unsigned char*)key.data()) + L"]";

    auto it = known_peers.find(key);
    if (it != known_peers.end() && !it->second.nickname.empty())
        return it->second.nickname + L" " + fp;

    return fp;
}

// Heading for a message we sent ourselves
std::string own_message_label(const std::string& key) {
    return "You -> [" +
        wstring_to_utf8(fingerprint_from_key((const unsigned char*)key.data())) + "]: ";
}

// Ask about an unknown key. Posted, so the prompt opens after clipboard handling is done.
// One prompt at a time; copying the key or message again asks again.
void request_new_peer(const std::string& key) {
    if (!pending_peer_key.empty() || !suggested_peer_key.empty()) return;

    pending_peer_key = key;
    if (!PostMessage(main_hwnd, WM_TYST_NEW_PEER, 0, 0))
        pending_peer_key.clear();
}

std::wstring generate_id() {
    const wchar_t charset[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const int length = 6;

    std::wstring result;
    result.reserve(length);

    for (int i = 0; i < length; i++) {
        unsigned int r = randombytes_uniform(36); // 26 letters + 10 digits
        result += charset[r];
    }

    return result;
}

std::wstring fingerprint_from_key(const unsigned char* key) {
    std::vector<unsigned char> short_key(
        key,
        key + 6
    );

    std::string encoded = base64_encode(short_key);

    // trim padding if present
    encoded = encoded.substr(0, 6);

    return std::wstring(encoded.begin(), encoded.end());
}

#pragma region post_quantum
// Quantum-safe keys. Each contact gets one long-term key made from two parts: the usual X25519
// shared key and an ML-KEM-768 secret (from Windows, nothing to download). An attacker has to
// break both. Messages look the same as before, only the key they are encrypted with is new.
//
// The one with the larger X25519 key starts: it makes the ML-KEM secret from the other's public
// ML-KEM key, and attaches the ciphertext to its messages until it gets one back made with the
// new key. Until then, and with contacts that can't do it, everything is as it was.

const unsigned char CARD_MAGIC[8] = { 'T', 'Y', 'S', 'T', 'P', 'Q', '0', '1' }; // key + ML-KEM public key
const unsigned char CT_MAGIC[8] = { 'T', 'Y', 'S', 'T', 'P', 'Q', '0', '2' };   // message + ML-KEM ciphertext
const size_t PQ_PUBLIC = 1184;      // ML-KEM-768 public key
const size_t PQ_CIPHERTEXT = 1088;
const size_t PQ_SECRET = 32;
const size_t PQ_BLOB_HEADER = 20;   // what Windows puts before a key

struct PqPeer {
    std::vector<unsigned char> ek;   // their ML-KEM public key
    std::vector<unsigned char> key;  // the combined key, 32 bytes, once there is one
    std::vector<unsigned char> ct;   // goes along with our messages until they answer
    bool confirmed = false;          // we have seen a message from them made with the key
};

std::map<std::string, PqPeer> pq_peers;
std::map<std::string, std::vector<unsigned char>> pending_cards; // from people not yet accepted
std::recursive_mutex pq_mutex;

BCRYPT_ALG_HANDLE pq_alg = nullptr;     // null if this Windows can't do ML-KEM
BCRYPT_KEY_HANDLE pq_key = nullptr;
std::vector<unsigned char> pq_seed;     // our private ML-KEM key
std::vector<unsigned char> pq_public;
std::vector<unsigned char> pq_header;
bool pq_seed_is_new = false;

// pq.bin: our private ML-KEM key and the state of every contact, protected like identity.bin
void save_pq() {
    std::vector<unsigned char> raw;
    auto put = [&](const void* data, size_t size) {
        raw.insert(raw.end(), (const unsigned char*)data, (const unsigned char*)data + size);
    };

    uint32_t magic = 0x51505954; // "TYPQ"
    uint32_t version = 1;
    uint16_t seed_size = (uint16_t)pq_seed.size();
    put(&magic, 4);
    put(&version, 4);
    put(&seed_size, 2);
    put(pq_seed.data(), seed_size);

    std::lock_guard<std::recursive_mutex> lock(pq_mutex);

    uint32_t count = (uint32_t)pq_peers.size();
    put(&count, 4);

    for (auto& [peer, state] : pq_peers) {
        uint8_t flags = (state.ek.size() == PQ_PUBLIC ? 1 : 0) | (state.key.size() == 32 ? 2 : 0) |
            (state.ct.size() == PQ_CIPHERTEXT ? 4 : 0) | (state.confirmed ? 8 : 0);
        put(peer.data(), crypto_box_PUBLICKEYBYTES);
        put(&flags, 1);
        if (flags & 1) put(state.ek.data(), PQ_PUBLIC);
        if (flags & 2) put(state.key.data(), 32);
        if (flags & 4) put(state.ct.data(), PQ_CIPHERTEXT);
    }

    DATA_BLOB input{ (DWORD)raw.size(), raw.data() };
    DATA_BLOB output{};
    if (!CryptProtectData(&input, NULL, NULL, NULL, NULL, 0, &output)) return;

    FILE* f;
    if (fopen_s(&f, "pq.bin", "wb") == 0) {
        fwrite(output.pbData, 1, output.cbData, f);
        fclose(f);
    }
    LocalFree(output.pbData);
}

void load_pq() {
    FILE* f;
    if (fopen_s(&f, "pq.bin", "rb") != 0) return;

    fseek(f, 0, SEEK_END);
    size_t size = ftell(f);
    rewind(f);
    std::vector<unsigned char> buffer(size);
    if (size) fread(buffer.data(), 1, size, f);
    fclose(f);
    if (!size) return;

    DATA_BLOB input{ (DWORD)buffer.size(), buffer.data() };
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, NULL, NULL, NULL, NULL, 0, &output)) return;

    const unsigned char* data = output.pbData;
    size_t left = output.cbData;
    auto take = [&](void* to, size_t n) {
        if (n > left) return false;
        memcpy(to, data, n);
        data += n;
        left -= n;
        return true;
    };

    std::lock_guard<std::recursive_mutex> lock(pq_mutex);

    uint32_t magic = 0, version = 0, count = 0;
    uint16_t seed_size = 0;
    std::vector<unsigned char> seed;
    std::map<std::string, PqPeer> peers;

    bool ok = take(&magic, 4) && take(&version, 4) && magic == 0x51505954 && version == 1 &&
        take(&seed_size, 2) && seed_size <= left;

    if (ok) {
        seed.resize(seed_size);
        ok = take(seed.data(), seed_size) && take(&count, 4);
    }

    for (uint32_t i = 0; ok && i < count; i++) {
        unsigned char peer[crypto_box_PUBLICKEYBYTES];
        uint8_t flags = 0;
        PqPeer state;

        ok = take(peer, sizeof peer) && take(&flags, 1);
        if (ok && (flags & 1)) { state.ek.resize(PQ_PUBLIC); ok = take(state.ek.data(), PQ_PUBLIC); }
        if (ok && (flags & 2)) { state.key.resize(32); ok = take(state.key.data(), 32); }
        if (ok && (flags & 4)) { state.ct.resize(PQ_CIPHERTEXT); ok = take(state.ct.data(), PQ_CIPHERTEXT); }
        state.confirmed = (flags & 8) != 0;
        if (ok) peers[pubkey_to_string(peer)] = state;
    }

    if (ok) {
        pq_seed = seed;
        pq_peers = peers;
    }
    LocalFree(output.pbData);
}

// Opens Windows' ML-KEM and loads or makes our key. False if Windows can't do it.
bool pq_init() {
    if (BCryptOpenAlgorithmProvider(&pq_alg, BCRYPT_MLKEM_ALGORITHM, nullptr, 0) != 0) {
        pq_alg = nullptr;
        return false;
    }

    if (!pq_seed.empty() && BCryptImportKeyPair(pq_alg, nullptr, BCRYPT_MLKEM_PRIVATE_SEED_BLOB, &pq_key,
        pq_seed.data(), (ULONG)pq_seed.size(), 0) != 0) pq_key = nullptr;

    if (!pq_key) {
        bool made = BCryptGenerateKeyPair(pq_alg, &pq_key, 0, 0) == 0 &&
            BCryptSetProperty(pq_key, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_768,
                sizeof(BCRYPT_MLKEM_PARAMETER_SET_768), 0) == 0 &&
            BCryptFinalizeKeyPair(pq_key, 0) == 0;
        ULONG size = 0;

        made = made && BCryptExportKey(pq_key, nullptr, BCRYPT_MLKEM_PRIVATE_SEED_BLOB, nullptr, 0, &size, 0) == 0;
        if (made) {
            pq_seed.assign(size, 0);
            made = BCryptExportKey(pq_key, nullptr, BCRYPT_MLKEM_PRIVATE_SEED_BLOB, pq_seed.data(), size, &size, 0) == 0;
        }
        if (!made) {
            pq_key = nullptr;
            pq_seed.clear();
            BCryptCloseAlgorithmProvider(pq_alg, 0);
            pq_alg = nullptr;
            return false;
        }
        pq_seed_is_new = true;
    }

    ULONG size = 0;
    std::vector<unsigned char> blob;
    if (BCryptExportKey(pq_key, nullptr, BCRYPT_MLKEM_ENCAPSULATION_BLOB, nullptr, 0, &size, 0) == 0) {
        blob.assign(size, 0);
        if (BCryptExportKey(pq_key, nullptr, BCRYPT_MLKEM_ENCAPSULATION_BLOB, blob.data(), size, &size, 0) != 0)
            blob.clear();
    }

    if (blob.size() != PQ_BLOB_HEADER + PQ_PUBLIC) {
        pq_alg = nullptr;
        return false;
    }

    pq_header.assign(blob.begin(), blob.begin() + PQ_BLOB_HEADER);
    pq_public.assign(blob.begin() + PQ_BLOB_HEADER, blob.end());
    return true;
}

bool pq_encapsulate(const std::vector<unsigned char>& their_public, std::vector<unsigned char>& ct,
    unsigned char secret[PQ_SECRET]) {
    if (!pq_alg || their_public.size() != PQ_PUBLIC) return false;

    std::vector<unsigned char> blob = pq_header;
    blob.insert(blob.end(), their_public.begin(), their_public.end());

    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptImportKeyPair(pq_alg, nullptr, BCRYPT_MLKEM_ENCAPSULATION_BLOB, &key,
        blob.data(), (ULONG)blob.size(), 0) != 0) return false;

    ct.assign(PQ_CIPHERTEXT, 0);
    ULONG secret_size = 0, ct_size = 0;
    bool ok = BCryptEncapsulate(key, secret, PQ_SECRET, &secret_size, ct.data(), (ULONG)ct.size(), &ct_size, 0) == 0 &&
        secret_size == PQ_SECRET && ct_size == PQ_CIPHERTEXT;

    BCryptDestroyKey(key);
    return ok;
}

bool pq_decapsulate(const unsigned char* ct, unsigned char secret[PQ_SECRET]) {
    if (!pq_key) return false;

    ULONG secret_size = 0;
    return BCryptDecapsulate(pq_key, (PUCHAR)ct, (ULONG)PQ_CIPHERTEXT, secret, PQ_SECRET, &secret_size, 0) == 0 &&
        secret_size == PQ_SECRET;
}

// X25519 and ML-KEM mixed, the same for both sides
bool pq_combine(const std::string& peer, const unsigned char* secret, std::vector<unsigned char>& key) {
    unsigned char shared[crypto_box_BEFORENMBYTES];
    if (crypto_box_beforenm(shared, (const unsigned char*)peer.data(), MY_SECRET_KEY) != 0) return false;

    std::string mine((const char*)MY_PUBLIC_KEY, crypto_box_PUBLICKEYBYTES);
    const std::string& low = mine < peer ? mine : peer;
    const std::string& high = mine < peer ? peer : mine;

    static const char label[] = "Tyst hybrid key v1";
    crypto_generichash_state state;
    crypto_generichash_init(&state, nullptr, 0, 32);
    crypto_generichash_update(&state, (const unsigned char*)label, sizeof label - 1);
    crypto_generichash_update(&state, (const unsigned char*)low.data(), low.size());
    crypto_generichash_update(&state, (const unsigned char*)high.data(), high.size());
    crypto_generichash_update(&state, shared, sizeof shared);
    crypto_generichash_update(&state, secret, PQ_SECRET);

    key.assign(32, 0);
    crypto_generichash_final(&state, key.data(), key.size());
    sodium_memzero(shared, sizeof shared);
    return true;
}

bool pq_starts_with(const std::string& peer) {
    return memcmp(MY_PUBLIC_KEY, peer.data(), crypto_box_PUBLICKEYBYTES) > 0;
}

// If it is on us to start the key with this contact and we can, do it now
void pq_prepare(const std::string& peer) {
    std::lock_guard<std::recursive_mutex> lock(pq_mutex);

    auto it = pq_peers.find(peer);
    if (!pq_alg || it == pq_peers.end()) return;

    PqPeer& state = it->second;
    if (!state.key.empty() || state.ek.size() != PQ_PUBLIC || !pq_starts_with(peer)) return;

    unsigned char secret[PQ_SECRET];
    std::vector<unsigned char> ct, key;
    if (!pq_encapsulate(state.ek, ct, secret) || !pq_combine(peer, secret, key)) return;
    sodium_memzero(secret, sizeof secret);

    state.key = key;
    state.ct = ct;
    state.confirmed = false;
    save_pq();
}

// A contact's ML-KEM public key. True if it was news.
bool pq_learn_card(const std::string& peer, const std::vector<unsigned char>& ek) {
    if (!pq_alg || ek.size() != PQ_PUBLIC) return false;
    std::lock_guard<std::recursive_mutex> lock(pq_mutex);

    auto it = pq_peers.find(peer);
    if (it != pq_peers.end() && (it->second.ek == ek || !it->second.key.empty())) return false; // never replaces a working key

    pq_peers[peer].ek = ek;
    save_pq();
    return true;
}

// A key someone posted is used if they are accepted as a contact
void pq_adopt_card(const std::string& peer) {
    std::lock_guard<std::recursive_mutex> lock(pq_mutex);

    auto it = pending_cards.find(peer);
    if (it == pending_cards.end()) return;

    pq_learn_card(peer, it->second);
    pending_cards.erase(it);
}

bool is_card(const std::vector<unsigned char>& data) {
    return data.size() == crypto_box_PUBLICKEYBYTES + sizeof CARD_MAGIC + PQ_PUBLIC &&
        memcmp(data.data() + crypto_box_PUBLICKEYBYTES, CARD_MAGIC, sizeof CARD_MAGIC) == 0;
}

std::string card_text(const std::string& peer, const unsigned char* ek) {
    std::vector<unsigned char> card(peer.begin(), peer.end());
    if (ek) {
        card.insert(card.end(), CARD_MAGIC, CARD_MAGIC + sizeof CARD_MAGIC);
        card.insert(card.end(), ek, ek + PQ_PUBLIC);
    }
    return PREFIX + base64_encode(card);
}

// What "Copy own public key" copies
std::string own_card() {
    return card_text(pubkey_to_string(MY_PUBLIC_KEY), pq_alg ? pq_public.data() : nullptr);
}

// A contact's key, with their ML-KEM key if we have it
std::string peer_card(const std::string& peer) {
    std::lock_guard<std::recursive_mutex> lock(pq_mutex);
    auto it = pq_peers.find(peer);
    bool has = it != pq_peers.end() && it->second.ek.size() == PQ_PUBLIC;
    return card_text(peer, has ? it->second.ek.data() : nullptr);
}

// Shown after a contact's code: nothing if they can't do it, "PQ" when it works
std::wstring pq_tag(const std::string& peer) {
    std::lock_guard<std::recursive_mutex> lock(pq_mutex);
    auto it = pq_peers.find(peer);
    if (it == pq_peers.end() || (it->second.ek.empty() && it->second.key.empty())) return L"";
    return !it->second.key.empty() && it->second.confirmed ? L" PQ" : L" PQ\u2026";
}

#pragma endregion

// Encrypt plaintext --> base64 packet
std::string encrypt_for(const std::string& key, const std::string& text) {

    const unsigned char* receiver_pub = (const unsigned char*)key.data();

    unsigned char nonce[crypto_box_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);

    // the combined key, if there is one, and the ciphertext it needs to go with
    std::vector<unsigned char> hybrid, ct;
    {
        std::lock_guard<std::recursive_mutex> lock(pq_mutex);
        pq_prepare(key);

        auto it = pq_peers.find(key);
        if (it != pq_peers.end() && !it->second.key.empty()) {
            hybrid = it->second.key;
            if (!it->second.confirmed) ct = it->second.ct;
        }
    }

    std::vector<unsigned char> ciphertext(
        text.size() + crypto_box_MACBYTES
    );

    int failed = hybrid.empty()
        ? crypto_box_easy(
            ciphertext.data(),
            (const unsigned char*)text.c_str(),
            text.size(),
            nonce,
            receiver_pub,
            MY_SECRET_KEY)
        : crypto_secretbox_easy(
            ciphertext.data(),
            (const unsigned char*)text.c_str(),
            text.size(),
            nonce,
            hybrid.data());
    if (failed) return "";

    std::vector<unsigned char> combined;

    // sender pubkey
    combined.insert(combined.end(),
        MY_PUBLIC_KEY,
        MY_PUBLIC_KEY + crypto_box_PUBLICKEYBYTES
    );

    // how the other side makes the key, until they have answered
    if (ct.size() == PQ_CIPHERTEXT) {
        combined.insert(combined.end(), CT_MAGIC, CT_MAGIC + sizeof CT_MAGIC);
        combined.insert(combined.end(), ct.begin(), ct.end());
    }

    // nonce
    combined.insert(combined.end(),
        nonce,
        nonce + crypto_box_NONCEBYTES
    );

    // ciphertext
    combined.insert(combined.end(),
        ciphertext.begin(),
        ciphertext.end()
    );

    return PREFIX + base64_encode(combined);
}

// Encrypts to the selected contact. Empty if there is none.
std::string encrypt_message(const std::string& text) {
    if (!has_target) return "";
    return encrypt_for(get_current_target_key(), text);
}

std::wstring get_fingerprint() {
    return fingerprint_from_key(MY_PUBLIC_KEY);
}

struct OpenedMessage {
    std::string peer;   // the other person's key
    std::string text;
    bool own = false;   // sent by us to peer
};

// Opens an encrypted block. The only thing it can change is what we know about the key of a
// contact: a new one from their first message, or that they have it.
bool open_message(const std::string& block, OpenedMessage& out) {
    if (block.rfind(PREFIX, 0) != 0) return false;

    std::vector<unsigned char> data = base64_decode(block.substr(PREFIX.size()));

    // a message that carries the ML-KEM ciphertext has it before the nonce
    const size_t key_size = crypto_box_PUBLICKEYBYTES;
    bool carries = data.size() >= key_size + sizeof CT_MAGIC + PQ_CIPHERTEXT + crypto_box_NONCEBYTES + crypto_box_MACBYTES &&
        memcmp(data.data() + key_size, CT_MAGIC, sizeof CT_MAGIC) == 0;
    const size_t nonce_at = carries ? key_size + sizeof CT_MAGIC + PQ_CIPHERTEXT : key_size;
    const size_t header = nonce_at + crypto_box_NONCEBYTES;
    if (data.size() < header + crypto_box_MACBYTES) return false;

    const unsigned char* nonce = data.data() + nonce_at;
    std::string plain(data.size() - header - crypto_box_MACBYTES, '\0');

    auto open_secret = [&](const std::vector<unsigned char>& key) {
        return key.size() == 32 && crypto_secretbox_open_easy(
            (unsigned char*)plain.data(), data.data() + header, data.size() - header, nonce, key.data()) == 0;
    };

    auto open_box = [&](const std::string& peer) {
        return crypto_box_open_easy(
            (unsigned char*)plain.data(), data.data() + header, data.size() - header, nonce,
            (const unsigned char*)peer.data(), MY_SECRET_KEY) == 0;
    };

    auto done = [&](const std::string& peer) {
        out.peer = peer;
        out.text = plain;
        return true;
    };

    std::lock_guard<std::recursive_mutex> lock(pq_mutex);

    out.own = memcmp(data.data(), MY_PUBLIC_KEY, key_size) == 0;

    if (!out.own) {
        std::string peer = pubkey_to_string(data.data());

        if (carries) {
            // they made the key and show how we get it
            unsigned char secret[PQ_SECRET];
            std::vector<unsigned char> key;

            if (!pq_decapsulate(data.data() + key_size + sizeof CT_MAGIC, secret) ||
                !pq_combine(peer, secret, key) || !open_secret(key)) return false;

            sodium_memzero(secret, sizeof secret);

            if (known_peers.count(peer)) {
                PqPeer& state = pq_peers[peer];
                if (state.key != key || !state.confirmed) {
                    state.key = key;
                    state.ct.clear();
                    state.confirmed = true;
                    save_pq();
                }
            }
            return done(peer);
        }

        auto it = pq_peers.find(peer);
        if (it != pq_peers.end() && open_secret(it->second.key)) {
            if (!it->second.confirmed) {
                it->second.confirmed = true; // they have the key
                save_pq();
            }
            return done(peer);
        }

        return open_box(peer) ? done(peer) : false;
    }

    // Our own message: the key is the same both ways, so find who it was sent to
    for (auto& [key, peer] : known_peers) {
        auto it = pq_peers.find(key);
        if (it != pq_peers.end() && open_secret(it->second.key)) return done(key);
        if (!carries && open_box(key)) return done(key);
    }

    return false;
}

DecryptResult decrypt_message(const std::string& text) {
    std::string encoded = text.substr(PREFIX.size());

    std::vector<unsigned char> data = base64_decode(encoded);
    if (data.empty()) return { DecryptResultType::Message, "[Invalid data]" };

    // new id message, with or without the ML-KEM key
    if (data.size() == crypto_box_PUBLICKEYBYTES || is_card(data)) {

        // ignore own identity
        if (memcmp(data.data(), MY_PUBLIC_KEY, crypto_box_PUBLICKEYBYTES) == 0) {
            return { DecryptResultType::Message, "[Ignoring self]" };
        }

        std::string key_str(
            (char*)data.data(),
            crypto_box_PUBLICKEYBYTES
        );

        std::vector<unsigned char> ek;
        if (is_card(data)) ek.assign(data.end() - PQ_PUBLIC, data.end());

        // A bare key proves nothing about who posted it, so it never changes the recipient
        if (known_peers.count(key_str)) {
            bool news = pq_learn_card(key_str, ek);
            return { DecryptResultType::Message,
                "[Key of " + wstring_to_utf8(peer_display_name(key_str)) + ", already a contact" +
                (news ? ", quantum-safe key added]" : "]") };
        }

        if (!ek.empty()) {
            std::lock_guard<std::recursive_mutex> lock(pq_mutex);
            pending_cards[key_str] = ek;
        }

        request_new_peer(key_str);

        return { DecryptResultType::Message,
            "[New key " + wstring_to_utf8(peer_display_name(key_str)) + "]" };
    }

    // normal enc message
    if (data.size() < crypto_box_PUBLICKEYBYTES + crypto_box_NONCEBYTES + crypto_box_MACBYTES) {
        return  { DecryptResultType::Error, "[Invalid data]" };
    }

    OpenedMessage opened;
    if (!open_message(text, opened)) {
        return { DecryptResultType::Error, "[Decryption failed]" };
    }

    const std::string& key = opened.peer;
    const std::string& msg = opened.text;

    if (opened.own) {
        return { DecryptResultType::Message,
            own_message_label(key) + msg };
    }

    // Only accepted contacts can become the recipient by messaging us
    if (known_peers.count(key)) {
        set_active_peer(key);
        return { DecryptResultType::Message,
            wstring_to_utf8(peer_display_name(key)) + " " + msg };
    }

    request_new_peer(key);

    return { DecryptResultType::Message,
        "[Unknown sender] " + wstring_to_utf8(peer_display_name(key)) + " " + msg };
}

#pragma endregion

#pragma region message_processing

// Message processing

std::vector<std::string> extract_encrypted_blocks(const std::string& text) {
    std::vector<std::string> results;

    size_t pos = 0;

    while ((pos = text.find(PREFIX, pos)) != std::string::npos) {

        size_t end = text.find_first_of(" \n\r\t", pos);

        if (end == std::string::npos) {
            end = text.length();
        }

        results.push_back(text.substr(pos, end - pos));

        pos = end;
    }

    return results;
}

std::vector<TextSegment> build_segments(const std::string& text) {
    std::vector<TextSegment> segments;

    size_t pos = 0;

    while (pos < text.size()) {
        size_t found = text.find(PREFIX, pos);

        // normal text before encrypted
        if (found == std::string::npos) {
            segments.push_back({ to_wstring(text.substr(pos)), true });
            break;
        }

        if (found > pos) {
            segments.push_back({
                to_wstring(text.substr(pos, found - pos)),
                true
                });
        }

        size_t end = text.find_first_of(" \n\r\t", found);
        if (end == std::string::npos) end = text.length();

        std::string block = text.substr(found, end - found);
        auto result = decrypt_message(block);

        segments.push_back({
            to_wstring(result.text),
            false
            });

        pos = end;
    }

    return segments;
}


std::string rebuild_text(const std::vector<TextSegment>& segments) {
    std::wstring result;

    for (const auto& seg : segments) {
        result += seg.text;
    }

    return wstring_to_utf8(result);
}

// Check if message starts with prefix
bool is_encrypted(const std::string& text) {
    return text.rfind(PREFIX, 0) == 0;
}

#pragma endregion


#pragma region overlay_logic
// Overlay logic

// For the fixed texts in the main window
HFONT create_app_font(int height) {
    return CreateFontW(
        height, 0, 0, 0,
        FW_NORMAL,
        FALSE, FALSE, FALSE,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE,
        L"Verdana"
    );
}

// Messages and names are drawn with DirectWrite, which does emoji in color. GDI can't.
// Only used on the UI thread.
struct TextSystem {
    ComPtr<IDWriteFactory> write;
    ComPtr<ID2D1Factory> draw;
    ComPtr<ID2D1DCRenderTarget> target;

    TextSystem() {
        DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), (IUnknown**)write.GetAddressOf());
        D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, draw.GetAddressOf());
        create_target();
    }

    void create_target() {
        target.Reset();
        if (!draw) return;

        D2D1_RENDER_TARGET_PROPERTIES options{};
        options.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
        options.pixelFormat = { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE };
        options.dpiX = options.dpiY = 96; // sizes are in pixels everywhere
        draw->CreateDCRenderTarget(&options, &target);
        if (target) target->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    }

    bool ready() const { return write && target; }
};

TextSystem& text_system() {
    static TextSystem system;
    return system;
}

// Every line is exactly height pixels, also with emoji in it. Null if it can't be created.
ComPtr<IDWriteTextLayout> create_text(const std::wstring& text, int height, float width, bool wrap = true) {
    const float ASCENT = 1.005f, LINE = 1.215f; // of Verdana, relative to the font size

    ComPtr<IDWriteTextFormat> format;
    ComPtr<IDWriteTextLayout> layout;
    IDWriteFactory* write = text_system().write.Get();

    if (!write || FAILED(write->CreateTextFormat(L"Verdana", nullptr, DWRITE_FONT_WEIGHT_NORMAL,
        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, height / LINE, L"", &format))) return nullptr;

    format->SetLineSpacing(DWRITE_LINE_SPACING_METHOD_UNIFORM, (float)height, height * ASCENT / LINE);
    format->SetWordWrapping(wrap ? DWRITE_WORD_WRAPPING_WRAP : DWRITE_WORD_WRAPPING_NO_WRAP);

    write->CreateTextLayout(text.c_str(), (UINT32)text.size(), format.Get(), max(width, 1.0f), 100000.0f, &layout);
    return layout;
}

SIZE text_size(IDWriteTextLayout* layout) {
    DWRITE_TEXT_METRICS metrics{};
    if (layout) layout->GetMetrics(&metrics);
    return { (LONG)std::ceil(metrics.widthIncludingTrailingWhitespace), (LONG)std::ceil(metrics.height) };
}

D2D1_COLOR_F to_d2d(COLORREF color) {
    return { GetRValue(color) / 255.0f, GetGValue(color) / 255.0f, GetBValue(color) / 255.0f, 1.0f };
}

// Calls paint with a Direct2D target that draws on the given part of hdc, in hdc's coordinates
template <class Paint>
void draw_on(HDC hdc, const RECT& area, Paint paint) {
    for (int attempt = 0; attempt < 2; attempt++) {
        ID2D1DCRenderTarget* target = text_system().target.Get();
        if (!target) return;

        GdiFlush();
        if (SUCCEEDED(target->BindDC(hdc, &area))) {
            target->BeginDraw();
            target->SetTransform(D2D1::Matrix3x2F::Translation(-(float)area.left, -(float)area.top));
            paint(target);
            if (SUCCEEDED(target->EndDraw())) return;
        }
        text_system().create_target(); // lost, for example when the display changed
    }
}

void draw_text(ID2D1RenderTarget* target, IDWriteTextLayout* layout, float x, float y, COLORREF color) {
    ComPtr<ID2D1SolidColorBrush> brush;
    if (!layout || FAILED(target->CreateSolidColorBrush(to_d2d(color), &brush))) return;

    target->DrawTextLayout({ x, y }, layout, brush.Get(), D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT);
}

// Lays out the popup text and returns the total height. Draws only if draw is true,
// so measuring and painting can't disagree.
int layout_overlay(HDC hdc, bool draw) {
    int y = OVERLAY_PAD_Y;

    auto add_text = [&](const std::wstring& text, int font_height, COLORREF color) {
        ComPtr<IDWriteTextLayout> layout = create_text(text, font_height, (float)OVERLAY_TEXT_WIDTH);
        int height = text_size(layout.Get()).cy;

        if (draw) {
            RECT area = { 0, y, OVERLAY_TEXT_WIDTH + 2 * OVERLAY_PAD_X, y + height };
            draw_on(hdc, area, [&](ID2D1RenderTarget* target) {
                draw_text(target, layout.Get(), (float)OVERLAY_PAD_X, (float)y, color);
            });
        }
        y += height;
    };

    for (auto& seg : overlay_segments)
        add_text(seg.text, 16, seg.red ? RGB(255, 80, 80) : RGB(230, 230, 230));

    y += 6;
    add_text(OVERLAY_HINT, 12, RGB(130, 130, 140));

    return y + OVERLAY_PAD_Y;
}

// Stays up until hide_overlay. A new message replaces the one being shown.
void show_overlay() {
    HDC hdc = GetDC(overlay_hwnd);
    int height = layout_overlay(hdc, false);
    ReleaseDC(overlay_hwnd, hdc);

    int width = OVERLAY_TEXT_WIDTH + 2 * OVERLAY_PAD_X;

    POINT cursor;
    GetCursorPos(&cursor);

    // keep the whole popup on screen, so it can always be read and clicked
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    GetMonitorInfo(MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST), &mi);
    RECT area = mi.rcWork;

    height = min(height, (int)(area.bottom - area.top));

    int x = max((int)area.left, min((int)cursor.x + 10, (int)area.right - width));
    int y = max((int)area.top, min((int)cursor.y - 60, (int)area.bottom - height));

    SetWindowRgn(overlay_hwnd, CreateRoundRectRgn(0, 0, width, height, 16, 16), TRUE);
    SetWindowPos(overlay_hwnd, HWND_TOPMOST, x, y, width, height,
        SWP_NOACTIVATE | SWP_SHOWWINDOW);

    InvalidateRect(overlay_hwnd, NULL, TRUE);
    UpdateWindow(overlay_hwnd);

    // Esc is only claimed while the popup is visible. No keyboard hook involved.
    if (!overlay_active)
        RegisterHotKey(overlay_hwnd, OVERLAY_HOTKEY_ID, MOD_NOREPEAT, VK_ESCAPE);

    overlay_active = true;
}

void hide_overlay() {
    UnregisterHotKey(overlay_hwnd, OVERLAY_HOTKEY_ID);
    ShowWindow(overlay_hwnd, SW_HIDE);
    overlay_active = false;
}

void update_window_region(HWND hwnd, int width, int height) {
    HRGN old = CreateRectRgn(0, 0, 0, 0);

    GetWindowRgn(hwnd, old);
    DeleteObject(old);

    HRGN region = CreateRoundRectRgn(0, 0, width, height, 20, 20);
    SetWindowRgn(hwnd, region, TRUE);
}

#pragma endregion


#pragma region screen_mode
// Screen mode
//
// Finds encrypted messages in the active window through UI Automation, the interface
// screen readers use, and draws the decrypted text over them. It is read-only: no hooks,
// no injection, no screenshots. The only input passed on is scrolling over a label. The search runs on Windows' side, so
// Tyst only ever receives text that contains PREFIX.

const wchar_t LABEL_CLASS[] = L"TystLabel";
const size_t MAX_SCREEN_LABELS = 50;
const DWORD SCREEN_TRACK_MS = 60;   // follow scrolling
const DWORD SCREEN_SEARCH_MS = 500; // look for new messages

bool create_automation(ComPtr<IUIAutomation>& uia) {
    if (FAILED(CoCreateInstance(__uuidof(CUIAutomation8), nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&uia)))) return false;

    // don't wait long for an app that has stopped responding
    ComPtr<IUIAutomation2> uia2;
    if (SUCCEEDED(uia.As(&uia2))) {
        uia2->put_ConnectionTimeout(1000);
        uia2->put_TransactionTimeout(2000);
    }
    return true;
}

// A focused text box that can be typed in and read, and is not a password
bool get_text_box(IUIAutomation* uia, ComPtr<IUIAutomationElement>& element,
    ComPtr<IUIAutomationTextPattern>& text, RECT& rect) {

    if (FAILED(uia->GetFocusedElement(&element)) || !element) return false;

    CONTROLTYPEID type = 0;
    BOOL password = TRUE, read_only = TRUE;
    ComPtr<IUIAutomationValuePattern> value;

    element->get_CurrentControlType(&type);
    if (type != UIA_EditControlTypeId && type != UIA_DocumentControlTypeId) return false;

    if (FAILED(element->get_CurrentIsPassword(&password)) || password) return false;
    if (FAILED(element->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&value))) || !value) return false;
    if (FAILED(value->get_CurrentIsReadOnly(&read_only)) || read_only) return false;
    if (FAILED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_PPV_ARGS(&text))) || !text) return false;

    return SUCCEEDED(element->get_CurrentBoundingRectangle(&rect));
}

class ScreenReader {

    ComPtr<IUIAutomation> uia;
    ComPtr<IUIAutomationCondition> condition;
    ComPtr<IUIAutomationCacheRequest> cache;
    struct Found {
        ComPtr<IUIAutomationElement> element;
        ComPtr<IUIAutomationTextRange> range; // the text, to ask which part of it is showing
        bool colors_read = false;
        ScreenHit colors;
    };
    std::vector<Found> elements;

public:
    bool init() {
        if (!create_automation(uia)) return false;

        VARIANT prefix;
        prefix.vt = VT_BSTR;
        prefix.bstrVal = SysAllocString(to_wstring(PREFIX).c_str());
        HRESULT hr = uia->CreatePropertyConditionEx(UIA_NamePropertyId, prefix,
            PropertyConditionFlags_MatchSubstring, &condition);
        VariantClear(&prefix);
        if (FAILED(hr)) return false;

        if (FAILED(uia->CreateCacheRequest(&cache))) return false;
        cache->AddProperty(UIA_NamePropertyId);
        cache->AddProperty(UIA_BoundingRectanglePropertyId);
        cache->AddProperty(UIA_IsOffscreenPropertyId);
        return true;
    }

    void clear() { elements.clear(); }
    IUIAutomation* automation() { return uia.Get(); }

    // Slow: search the whole window
    void search(HWND hwnd) {
        ComPtr<IUIAutomationElement> root;
        ComPtr<IUIAutomationElementArray> found;

        if (FAILED(uia->ElementFromHandle(hwnd, &root)) || !root ||
            FAILED(root->FindAllBuildCache(TreeScope_Descendants, condition.Get(), cache.Get(), &found)) ||
            !found) {
            elements.clear();
            return;
        }

        elements.clear();

        int count = 0;
        found->get_Length(&count);
        for (int i = 0; i < count; i++) {
            ComPtr<IUIAutomationElement> element;
            if (FAILED(found->GetElement(i, &element)) || !element) continue;

            Found entry;
            entry.element = element;
            entry.range = text_range(element.Get());
            elements.push_back(std::move(entry));
        }
    }

    static ComPtr<IUIAutomationTextRange> text_range(IUIAutomationElement* element) {
        ComPtr<IUIAutomationTextPattern> pattern;
        ComPtr<IUIAutomationTextChildPattern> child;
        ComPtr<IUIAutomationTextRange> range;

        if (SUCCEEDED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_PPV_ARGS(&pattern))) && pattern)
            pattern->get_DocumentRange(&range);
        else if (SUCCEEDED(element->GetCurrentPatternAs(UIA_TextChildPatternId, IID_PPV_ARGS(&child))) && child)
            child->get_TextRange(&range);

        return range;
    }

    // The part of the text that is showing. An element can be taller than that, for example a
    // long code block that scrolls, and a label that big would cover the messages next to it.
    static bool showing(IUIAutomationTextRange* range, RECT& bounds) {
        SAFEARRAY* rects = nullptr;
        if (!range || FAILED(range->GetBoundingRectangles(&rects)) || !rects) return false;

        bool any = false;
        double* values = nullptr;
        LONG low = 0, high = -1;

        if (SUCCEEDED(SafeArrayGetLBound(rects, 1, &low)) && SUCCEEDED(SafeArrayGetUBound(rects, 1, &high)) &&
            SUCCEEDED(SafeArrayAccessData(rects, (void**)&values))) {
            bounds = { LONG_MAX, LONG_MAX, LONG_MIN, LONG_MIN };

            for (LONG i = 0; i + 3 <= high - low; i += 4) {
                if (values[i + 2] < 1 || values[i + 3] < 1) continue;
                bounds.left = min(bounds.left, (LONG)floor(values[i]));
                bounds.top = min(bounds.top, (LONG)floor(values[i + 1]));
                bounds.right = max(bounds.right, (LONG)ceil(values[i] + values[i + 2]));
                bounds.bottom = max(bounds.bottom, (LONG)ceil(values[i + 1] + values[i + 3]));
                any = true;
            }
            SafeArrayUnaccessData(rects);
        }

        SafeArrayDestroy(rects);
        return any;
    }

    // Ask the app for the colors of the text. This reads no pixels.
    static void read_colors(IUIAutomationElement* element, ScreenHit& hit) {
        ComPtr<IUIAutomationTextPattern> pattern;
        ComPtr<IUIAutomationTextChildPattern> child;
        ComPtr<IUIAutomationTextRange> range;

        if (SUCCEEDED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_PPV_ARGS(&pattern))) && pattern)
            pattern->get_DocumentRange(&range);
        else if (SUCCEEDED(element->GetCurrentPatternAs(UIA_TextChildPatternId, IID_PPV_ARGS(&child))) && child)
            child->get_TextRange(&range);

        if (!range) return;

        VARIANT back, fore;
        VariantInit(&back);
        VariantInit(&fore);
        range->GetAttributeValue(UIA_BackgroundColorAttributeId, &back);
        range->GetAttributeValue(UIA_ForegroundColorAttributeId, &fore);

        // anything else means mixed or not supported
        if (back.vt == VT_I4 && fore.vt == VT_I4) {
            hit.has_colors = true;
            hit.back = (COLORREF)back.lVal & 0xFFFFFF;
            hit.fore = (COLORREF)fore.lVal & 0xFFFFFF;
        }

        VariantClear(&back);
        VariantClear(&fore);
    }

    // Fast: re-read only what search found. Anything that is gone drops out.
    std::vector<ScreenHit> read(HWND hwnd) {
        std::vector<ScreenHit> hits;

        RECT window{};
        if (elements.empty() || !GetWindowRect(hwnd, &window)) return hits;

        for (auto& found : elements) {
            if (hits.size() >= MAX_SCREEN_LABELS) break;

            ComPtr<IUIAutomationElement> fresh;
            if (FAILED(found.element->BuildUpdatedCache(cache.Get(), &fresh)) || !fresh) continue;

            BOOL offscreen = TRUE;
            ScreenHit hit{};
            BSTR name = nullptr;
            RECT visible;

            if (FAILED(fresh->get_CachedIsOffscreen(&offscreen)) || offscreen) continue;
            if (FAILED(fresh->get_CachedBoundingRectangle(&hit.rect))) continue;
            if (hit.rect.right - hit.rect.left < 20 || hit.rect.bottom - hit.rect.top < 8) continue;
            if (!IntersectRect(&visible, &hit.rect, &window)) continue;

            // Cut off what is not showing, but only when it is clearly more than the text itself,
            // so the usual few pixels around a line don't matter
            RECT shown;
            if (showing(found.range.Get(), shown)) {
                const LONG slack = 6;
                if (hit.rect.top < shown.top - slack) hit.rect.top = shown.top;
                if (hit.rect.bottom > shown.bottom + slack) hit.rect.bottom = shown.bottom;
                if (hit.rect.left < shown.left - slack) hit.rect.left = shown.left;
                if (hit.rect.right > shown.right + slack) hit.rect.right = shown.right;
                if (hit.rect.right - hit.rect.left < 20 || hit.rect.bottom - hit.rect.top < 8) continue;
            }

            if (FAILED(fresh->get_CachedName(&name)) || !name) continue;

            hit.window = window;
            hit.text.assign(name, SysStringLen(name));
            SysFreeString(name);

            // once per search is enough
            if (!found.colors_read) {
                read_colors(found.element.Get(), found.colors);
                found.colors_read = true;
            }

            hit.app = hwnd;
            hit.has_colors = found.colors.has_colors;
            hit.back = found.colors.back;
            hit.fore = found.colors.fore;
            hits.push_back(std::move(hit));
        }

        return hits;
    }
};

bool is_own_window(HWND hwnd);

// The text box being typed in, if any
ComposeBox find_compose_box(IUIAutomation* uia, HWND app) {
    ComposeBox box;
    if (GetForegroundWindow() != app) return box;

    ComPtr<IUIAutomationElement> element;
    ComPtr<IUIAutomationTextPattern> text;
    RECT rect{};
    if (!get_text_box(uia, element, text, rect)) return box;

    wchar_t title[256] = L"";
    GetWindowTextW(app, title, 256);

    box.app = app;
    box.rect = rect;
    for (const wchar_t* c = title; *c; c++) // without counters such as "(3)"
        if (!iswdigit(*c) && !iswspace(*c) && !wcschr(L"()*\x2022\x25CF", *c)) box.title += *c;
    return box;
}

bool is_own_window(HWND hwnd) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    return pid == GetCurrentProcessId();
}

// The active window, unless it blocks screen capture. While Tyst itself is active, because
// text in a label is being selected or a setting changed, that is still the previous window.
HWND get_readable_window(HWND previous) {
    HWND hwnd = GetForegroundWindow();
    if (hwnd && is_own_window(hwnd)) hwnd = previous;
    if (!hwnd || !IsWindowVisible(hwnd) || IsIconic(hwnd)) return nullptr;

    DWORD affinity = WDA_NONE;
    if (GetWindowDisplayAffinity(hwnd, &affinity) && affinity != WDA_NONE) return nullptr;

    return hwnd;
}

void screen_thread_main() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return;
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    {
        ScreenReader reader;
        bool ready = reader.init();

        HWND last_window = nullptr;
        ULONGLONG next_search = 0;
        std::vector<ScreenHit> published;
        ComposeBox published_compose;

        while (ready && screen_thread_running) {
            if (!screen_mode) {
                reader.clear();
                published.clear();
                published_compose = {};
                last_window = nullptr;
                WaitForSingleObject(screen_wake, INFINITE);
                continue;
            }

            HWND hwnd = get_readable_window(last_window);

            if (hwnd != last_window) {
                reader.clear();
                last_window = hwnd;
                next_search = 0;
            }

            if (hwnd && GetTickCount64() >= next_search) {
                ULONGLONG start = GetTickCount64();
                reader.search(hwnd);
                ULONGLONG end = GetTickCount64();

                // back off in windows that are slow to search
                next_search = end + max((ULONGLONG)SCREEN_SEARCH_MS, (end - start) * 5);
            }

            std::vector<ScreenHit> hits;
            if (hwnd) hits = reader.read(hwnd);
            if (get_readable_window(last_window) != hwnd) hits.clear();

            HWND front = GetForegroundWindow();
            wchar_t front_class[32] = L"";
            if (front) GetClassNameW(front, front_class, 32);
            bool tyst_in_front = front && is_own_window(front) && wcscmp(front_class, LABEL_CLASS) != 0;
            for (auto& hit : hits) hit.tyst_in_front = tyst_in_front;

            ComposeBox compose;
            if (enter_mode && hwnd) compose = find_compose_box(reader.automation(), hwnd);

            if (hits != published || !(compose == published_compose)) {
                published = hits;
                published_compose = compose;
                {
                    std::lock_guard<std::mutex> lock(screen_mutex);
                    screen_hits = std::move(hits);
                    screen_compose = compose;
                }
                PostMessage(main_hwnd, WM_TYST_SCREEN, 0, 0);
            }

            WaitForSingleObject(screen_wake, SCREEN_TRACK_MS);
        }
    }

    CoUninitialize();
}

// Labels (UI thread)

struct ScreenLabel {
    RECT rect{};
    RECT window{};
    HWND app = nullptr;
    std::wstring text;
    COLORREF color = 0;
    COLORREF back = 0;
    std::vector<TextRange> cleartext; // typed around the encrypted part, shown in red

    // Where the label is drawn relative to rect. Glides to zero.
    double offset_x = 0, offset_y = 0;
    double speed_x = 0, speed_y = 0; // pixels per second
};

// Grow labels a little past the text, so rounded corners don't uncover it
const int LABEL_GROW_X = 5;
const int LABEL_GROW_Y = 3;
const int LABEL_RADIUS = 9;

// How fast labels glide to a new position. Browsers report positions only about twice a
// second while scrolling, so a glide takes nearly that long to look like one movement.
const double LABEL_GLIDE = 8.0;
const UINT_PTR LABEL_TIMER_ID = 3;
const UINT_PTR LABEL_SCROLL_TIMER_ID = 4;

bool labels_gliding = false;
ULONGLONG label_step_time = 0; // microseconds

std::vector<HWND> label_windows;            // reused between updates
std::map<HWND, ScreenLabel> screen_labels;  // what each visible label shows

// Replaces every block we can open with its text. False if there are none.
bool decrypt_screen_text(const std::wstring& wtext, std::wstring& out, bool& unknown,
    std::vector<std::string>* peers = nullptr, std::vector<TextRange>* cleartext = nullptr) {
    static const char* BLOCK_CHARS =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    std::string text = wstring_to_utf8(wtext);
    std::wstring result;
    bool opened_any = false;
    size_t pos = 0;

    unknown = false;

    auto add_cleartext = [&](const std::string& part) {
        int from = (int)result.size();
        result += to_wstring(part);
        if (cleartext && part.find_first_not_of(" \t\r\n") != std::string::npos)
            cleartext->push_back({ from, (int)result.size() });
    };

    while (true) {
        size_t start = text.find(PREFIX, pos);
        if (start == std::string::npos) break;

        size_t end = text.find_first_not_of(BLOCK_CHARS, start + PREFIX.size());
        if (end == std::string::npos) end = text.size();

        add_cleartext(text.substr(pos, start - pos));

        std::string block = text.substr(start, end - start);
        OpenedMessage opened;

        if (open_message(block, opened)) {
            std::wstring name = peer_display_name(opened.peer);

            if (opened.own) {
                result += to_wstring(own_message_label(opened.peer));
            }
            else if (known_peers.count(opened.peer)) {
                result += name + L": ";
            }
            else {
                result += L"Unknown sender " + name + L": ";
                unknown = true;
            }

            result += to_wstring(opened.text);
            opened_any = true;
            if (peers) peers->push_back(opened.peer);
        }
        else {
            result += to_wstring(block);
        }

        pos = end;
    }

    add_cleartext(text.substr(pos));
    out = result;
    return opened_any;
}

const ScreenText& get_screen_text(const std::wstring& text) {
    auto it = screen_texts.find(text);
    if (it != screen_texts.end()) return it->second;

    if (screen_texts.size() >= MAX_SCREEN_TEXTS) screen_texts.clear();

    ScreenText& entry = screen_texts[text];
    entry.opened = decrypt_screen_text(text, entry.text, entry.unknown, &entry.peers, &entry.cleartext);
    return entry;
}

int brightness(COLORREF c) {
    return (GetRValue(c) * 299 + GetGValue(c) * 587 + GetBValue(c) * 114) / 1000;
}

double contrast(COLORREF a, COLORREF b) {
    auto light = [](COLORREF c) {
        auto channel = [](int v) {
            double x = v / 255.0;
            return x <= 0.04045 ? x / 12.92 : std::pow((x + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * channel(GetRValue(c)) + 0.7152 * channel(GetGValue(c)) +
            0.0722 * channel(GetBValue(c)) + 0.05;
    };
    double x = light(a), y = light(b);
    return x > y ? x / y : y / x;
}

// A red that can be read on this background
COLORREF warning_red(COLORREF back) {
    const COLORREF reds[] = { RGB(255, 95, 95), RGB(190, 0, 0), RGB(90, 0, 0) };
    COLORREF best = reds[0];

    for (COLORREF red : reds) {
        if (contrast(red, back) >= 4) return red;
        if (contrast(red, back) > contrast(best, back)) best = red;
    }
    return best;
}

std::vector<ScreenLabel> build_screen_labels(const std::vector<ScreenHit>& hits) {
    std::vector<ScreenLabel> labels;

    for (size_t i = 0; i < hits.size(); i++) {

        // Apps often expose a message and its container. Keep only the innermost one.
        bool has_inner = false;
        for (size_t j = 0; j < hits.size() && !has_inner; j++) {
            RECT common;
            if (i == j || !IntersectRect(&common, &hits[i].rect, &hits[j].rect)) continue;
            if (!EqualRect(&common, &hits[j].rect)) continue;
            has_inner = !EqualRect(&hits[i].rect, &hits[j].rect) || j > i;
        }
        if (has_inner) continue;

        const ScreenText& decrypted = get_screen_text(hits[i].text);
        if (!decrypted.opened) continue;

        ScreenLabel label;
        label.text = decrypted.text;
        label.app = hits[i].app;
        label.cleartext = decrypted.cleartext;

        // look like the original message, or Tyst's own colors if the app doesn't report them
        label.back = hits[i].has_colors ? hits[i].back : RGB(36, 30, 52);
        label.color = hits[i].has_colors ? hits[i].fore : RGB(235, 235, 240);

        bool dark = brightness(label.back) < 128;
        if (decrypted.unknown)
            label.color = dark ? RGB(255, 170, 60) : RGB(170, 70, 0);
        else if (std::abs(brightness(label.color) - brightness(label.back)) < 60)
            label.color = dark ? RGB(235, 235, 240) : RGB(20, 20, 20);
        label.rect = hits[i].rect;
        InflateRect(&label.rect, LABEL_GROW_X, LABEL_GROW_Y);
        label.window = hits[i].window;
        labels.push_back(std::move(label));
    }

    return labels;
}

struct LabelLine {
    int start = 0;
    int length = 0;
    RECT rect{};
};

struct LabelLayout {
    int font_height = 0;
    ComPtr<IDWriteTextLayout> text;
    POINT origin{};
    std::vector<LabelLine> lines;
};

std::map<HWND, LabelLayout> label_layouts;

// Selected characters, from select_anchor to select_end in either direction
HWND selected_label = nullptr;
int select_anchor = 0;
int select_end = 0;
bool selecting = false;

// Finds the largest font that fits and centers the lines vertically
LabelLayout layout_label(const std::wstring& text, const RECT& area, int dpi) {
    LabelLayout layout;
    int available = area.bottom - area.top;

    for (int size = 16; size >= 10; size--) {
        int height = MulDiv(size, dpi, 96);
        layout.font_height = height;
        layout.text = create_text(text, height, (float)(area.right - area.left));
        if (!layout.text) return layout;

        UINT32 count = 0;
        layout.text->GetLineMetrics(nullptr, 0, &count);

        bool fits = (int)count * height <= available;
        if (!fits && size > 10) continue;

        std::vector<DWRITE_LINE_METRICS> metrics(count);
        layout.text->GetLineMetrics(metrics.data(), count, &count);

        int shown = fits ? (int)count : max(1, min((int)count, available / height));
        layout.origin = { area.left, area.top + (fits ? (available - (int)count * height) / 2 : 0) };

        int start = 0;
        for (int i = 0; i < shown; i++) {
            LabelLine line;
            line.start = start;
            line.length = (int)(metrics[i].length - metrics[i].trailingWhitespaceLength);
            start += (int)metrics[i].length;

            float right = 0, top = 0;
            DWRITE_HIT_TEST_METRICS hit;
            if (line.length)
                layout.text->HitTestTextPosition(line.start + line.length - 1, TRUE, &right, &top, &hit);

            int y = layout.origin.y + i * height;
            line.rect = { area.left, y, area.left + (int)std::ceil(right), y + height };
            layout.lines.push_back(line);
        }
        break;
    }

    return layout;
}

// How much of a pixel is inside a rounded rectangle, 0 to 1. Gives smooth corners.
float rounded_coverage(int x, int y, const RECT& r, float radius) {
    float dx = max(r.left + radius - (x + 0.5f), (x + 0.5f) - (r.right - radius));
    float dy = max(r.top + radius - (y + 0.5f), (y + 0.5f) - (r.bottom - radius));
    if (dx <= 0 || dy <= 0) return 1.0f;

    return min(1.0f, max(0.0f, radius - std::sqrt(dx * dx + dy * dy) + 0.5f));
}

// Draws the label into a bitmap with per-pixel transparency. The box uses box_opacity, the
// text always has a solid background so the encrypted text can't show through it.
void render_label(HWND hwnd, const ScreenLabel& label) {
    int width = label.rect.right - label.rect.left;
    int height = label.rect.bottom - label.rect.top;
    int dpi = (int)GetDpiForWindow(hwnd);

    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height; // top-down
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;

    BYTE* pixels = nullptr;
    HBITMAP bitmap = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, (void**)&pixels, nullptr, 0);
    if (!bitmap) return;

    HDC hdc = CreateCompatibleDC(nullptr);
    HBITMAP old_bitmap = (HBITMAP)SelectObject(hdc, bitmap);

    RECT all = { 0, 0, width, height };
    HBRUSH bg = CreateSolidBrush(label.back);
    FillRect(hdc, &all, bg);
    DeleteObject(bg);

    // start the text where the original starts
    RECT area = all;
    InflateRect(&area, -(LABEL_GROW_X + 2), -LABEL_GROW_Y);

    LabelLayout& layout = label_layouts[hwnd];
    layout = layout_label(label.text, area, dpi);

    int select_from = hwnd == selected_label ? min(select_anchor, select_end) : 0;
    int select_to = hwnd == selected_label ? max(select_anchor, select_end) : 0;

    if (layout.text && !layout.lines.empty()) draw_on(hdc, all, [&](ID2D1RenderTarget* target) {
        D2D1_POINT_2F origin = { (float)layout.origin.x, (float)layout.origin.y };

        auto color_range = [&](int from, int to, COLORREF color) {
            ComPtr<ID2D1SolidColorBrush> brush;
            if (from < to && SUCCEEDED(target->CreateSolidColorBrush(to_d2d(color), &brush)))
                layout.text->SetDrawingEffect(brush.Get(), { (UINT32)from, (UINT32)(to - from) });
        };

        for (auto& range : label.cleartext) color_range(range.start, range.end, warning_red(label.back));
        color_range(select_from, select_to, RGB(255, 255, 255));

        // leave out lines there is no room for
        target->PushAxisAlignedClip({ 0, 0, (float)width, (float)layout.lines.back().rect.bottom },
            D2D1_ANTIALIAS_MODE_ALIASED);

        if (select_from < select_to) {
            UINT32 count = 0;
            layout.text->HitTestTextRange(select_from, select_to - select_from, origin.x, origin.y, nullptr, 0, &count);
            std::vector<DWRITE_HIT_TEST_METRICS> parts(count);

            ComPtr<ID2D1SolidColorBrush> brush;
            if (count && SUCCEEDED(layout.text->HitTestTextRange(select_from, select_to - select_from,
                origin.x, origin.y, parts.data(), count, &count)) &&
                SUCCEEDED(target->CreateSolidColorBrush(to_d2d(RGB(0, 103, 192)), &brush))) {

                for (auto& part : parts)
                    target->FillRectangle({ part.left, part.top, part.left + part.width, part.top + part.height },
                        brush.Get());
            }
        }

        draw_text(target, layout.text.Get(), origin.x, origin.y, label.color);
        target->PopAxisAlignedClip();
    });
    GdiFlush();

    // the colors belong to the drawing target, so don't keep them
    if (layout.text) layout.text->SetDrawingEffect(nullptr, { 0, (UINT32)label.text.size() });

    std::vector<float> opacity((size_t)width * height, box_opacity / 100.0f);

    for (auto& line : layout.lines) {
        if (!line.length) continue;

        RECT solid = line.rect, inside;
        InflateRect(&solid, 4, 1);
        IntersectRect(&inside, &solid, &all);

        for (int y = inside.top; y < inside.bottom; y++)
            for (int x = inside.left; x < inside.right; x++) {
                float& o = opacity[(size_t)y * width + x];
                o = max(o, rounded_coverage(x, y, solid, 4.0f));
            }
    }

    float radius = min((float)MulDiv(LABEL_RADIUS, dpi, 96), min(width, height) / 2.0f);

    for (int y = 0; y < height; y++) {
        for (int x = 0; x < width; x++) {
            size_t i = (size_t)y * width + x;
            float alpha = opacity[i] * rounded_coverage(x, y, all, radius);

            BYTE* p = pixels + i * 4;
            for (int c = 0; c < 3; c++) p[c] = (BYTE)(p[c] * alpha + 0.5f);
            p[3] = (BYTE)(255 * alpha + 0.5f);
        }
    }

    POINT origin = { 0, 0 };
    SIZE size = { width, height };
    BLENDFUNCTION blend = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    UpdateLayeredWindow(hwnd, nullptr, nullptr, &size, hdc, &origin, 0, &blend, ULW_ALPHA);

    SelectObject(hdc, old_bitmap);
    DeleteDC(hdc);
    DeleteObject(bitmap);
}

void redraw_label(HWND hwnd) {
    auto it = screen_labels.find(hwnd);
    if (it != screen_labels.end()) render_label(hwnd, it->second);
}

void set_box_opacity(int percent) {
    box_opacity = max(0, min(100, percent));
    for (auto& [hwnd, label] : screen_labels) render_label(hwnd, label);
}

// Selecting and copying

// Index of the character boundary closest to a point in the label
int label_char_at(HWND hwnd, int x, int y) {
    auto label = screen_labels.find(hwnd);
    if (label == screen_labels.end()) return 0;

    const LabelLayout& layout = label_layouts[hwnd];
    if (layout.lines.empty()) return 0;

    const LabelLine* line = &layout.lines.back();
    for (auto& candidate : layout.lines) {
        if (y < candidate.rect.bottom) {
            line = &candidate;
            break;
        }
    }

    BOOL trailing = FALSE, inside = FALSE;
    DWRITE_HIT_TEST_METRICS hit{};
    if (FAILED(layout.text->HitTestPoint((float)(x - layout.origin.x),
        (line->rect.top + line->rect.bottom) / 2.0f - layout.origin.y, &trailing, &inside, &hit))) return line->start;

    int index = (int)(hit.textPosition + (trailing ? hit.length : 0));
    return max(line->start, min(index, line->start + line->length));
}

void clear_label_selection() {
    HWND hwnd = selected_label;
    selected_label = nullptr;
    selecting = false;
    select_anchor = select_end = 0;

    if (hwnd) redraw_label(hwnd);
}

// Hands the keyboard back to the app the label belongs to
void leave_label(HWND hwnd) {
    auto it = screen_labels.find(hwnd);
    if (GetForegroundWindow() == hwnd && it != screen_labels.end() && IsWindow(it->second.app))
        SetForegroundWindow(it->second.app);

    if (hwnd == selected_label) clear_label_selection();
}

void copy_label_selection() {
    auto it = screen_labels.find(selected_label);
    if (it == screen_labels.end() || select_anchor == select_end) return;

    int from = min(select_anchor, select_end);
    int to = max(select_anchor, select_end);

    internal_change = true; // copy as it is, don't encrypt it
    set_clipboard_text(it->second.text.substr(from, to - from));
}

void set_labels_click_through(bool through) {
    for (HWND hwnd : label_windows) {
        LONG_PTR style = GetWindowLongPtr(hwnd, GWL_EXSTYLE);
        LONG_PTR wanted = through ? style | WS_EX_TRANSPARENT : style & ~(LONG_PTR)WS_EX_TRANSPARENT;
        if (wanted == style) continue;

        SetWindowLongPtr(hwnd, GWL_EXSTYLE, wanted);
        SetWindowPos(hwnd, nullptr, 0, 0, 0, 0, // makes the new style count right away
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
}

// Labels cover the app, so pass scrolling on to whatever is underneath. Browsers ignore it
// while a label is in the way, so labels let the mouse through for a moment. The rest of the
// scroll then goes straight to the app.
void forward_scroll(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto it = screen_labels.find(hwnd);
    if (it == screen_labels.end() || !IsWindow(it->second.app)) return;

    HWND target = it->second.app;
    POINT screen = { (short)LOWORD(lParam), (short)HIWORD(lParam) };

    while (true) {
        POINT pt = screen;
        ScreenToClient(target, &pt);
        HWND child = ChildWindowFromPointEx(target, pt, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED);
        if (!child || child == target) break;
        target = child;
    }

    set_labels_click_through(true);
    SetTimer(main_hwnd, LABEL_SCROLL_TIMER_ID, 300, NULL);

    PostMessage(target, msg, wParam, lParam);
}

LRESULT CALLBACK LabelProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    int x = (short)LOWORD(lParam);
    int y = (short)HIWORD(lParam);

    switch (msg) {
    case WM_SETCURSOR:
        SetCursor(LoadCursor(nullptr, IDC_IBEAM));
        return TRUE;

    case WM_MOUSEWHEEL:
    case WM_MOUSEHWHEEL:
        forward_scroll(hwnd, msg, wParam, lParam);
        return 0;

    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK: {
        clear_label_selection();

        // take the keyboard, so Ctrl+C comes here
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);

        selected_label = hwnd;

        if (msg == WM_LBUTTONDBLCLK) {
            select_anchor = 0;
            select_end = (int)screen_labels[hwnd].text.size();
        }
        else {
            select_anchor = select_end = label_char_at(hwnd, x, y);
            selecting = true;
            SetCapture(hwnd);
        }

        redraw_label(hwnd);
        return 0;
    }

    case WM_MOUSEMOVE:
        if (selecting && hwnd == selected_label) {
            int end = label_char_at(hwnd, x, y);
            if (end != select_end) {
                select_end = end;
                redraw_label(hwnd);
            }
        }
        return 0;

    case WM_LBUTTONUP:
        if (selecting) {
            selecting = false;
            ReleaseCapture();
            if (select_anchor == select_end) leave_label(hwnd); // just a click
        }
        return 0;

    case WM_CAPTURECHANGED:
        selecting = false;
        return 0;

    case WM_KILLFOCUS:
        if (hwnd == selected_label) clear_label_selection();
        return 0;

    case WM_KEYDOWN: {
        bool ctrl = GetKeyState(VK_CONTROL) < 0;

        if (wParam == 'C' && ctrl) {
            copy_label_selection();
            leave_label(hwnd);
        }
        else if (wParam == 'A' && ctrl && hwnd == selected_label) {
            select_anchor = 0;
            select_end = (int)screen_labels[hwnd].text.size();
            redraw_label(hwnd);
        }
        else if (wParam == VK_ESCAPE) {
            leave_label(hwnd);
        }
        return 0;
    }
    }

    return DefWindowProc(hwnd, msg, wParam, lParam);
}

ULONGLONG now_us() {
    LARGE_INTEGER count, frequency;
    QueryPerformanceCounter(&count);
    QueryPerformanceFrequency(&frequency);
    return (ULONGLONG)((double)count.QuadPart * 1000000.0 / (double)frequency.QuadPart);
}

// Puts the window where the label currently is, cut off at the edge of the app's window
void place_label(HWND hwnd, const ScreenLabel& label) {
    RECT r = label.rect;
    OffsetRect(&r, (int)std::lround(label.offset_x), (int)std::lround(label.offset_y));

    RECT visible;
    IntersectRect(&visible, &r, &label.window);
    if (!IsRectEmpty(&visible)) OffsetRect(&visible, -r.left, -r.top);

    RECT current{};
    if (GetWindowRgnBox(hwnd, &current) == ERROR || !EqualRect(&current, &visible))
        SetWindowRgn(hwnd, CreateRectRgnIndirect(&visible), TRUE);

    // above the app, but below Tyst's own window while that is being used
    HWND front = GetForegroundWindow();
    bool below = front && is_own_window(front) && !screen_labels.count(front);

    SetWindowPos(hwnd, below ? front : HWND_TOPMOST,
        r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOACTIVATE);
}

// One axis of a critically damped spring: speeds up and slows down softly, without bouncing,
// and keeps its speed when the target moves mid-glide
void glide(double& offset, double& speed, double seconds) {
    double decay = std::exp(-LABEL_GLIDE * seconds);
    double step = (speed + LABEL_GLIDE * offset) * seconds;

    offset = (offset + step) * decay;
    speed = (speed - LABEL_GLIDE * step) * decay;

    if (std::abs(offset) < 0.5 && std::abs(speed) < 5) offset = speed = 0;
}

void start_label_glide() {
    if (labels_gliding) return;

    labels_gliding = true;
    label_step_time = now_us();

    // The main loop steps once per screen frame. The timer covers prompts and window drags,
    // where Windows runs its own loop.
    SetTimer(main_hwnd, LABEL_TIMER_ID, 15, NULL);
}

void step_labels(double seconds) {
    auto old_dpi = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    bool moving = false;

    for (auto& [hwnd, label] : screen_labels) {
        if (!label.offset_x && !label.offset_y && !label.speed_x && !label.speed_y) continue;

        glide(label.offset_x, label.speed_x, seconds);
        glide(label.offset_y, label.speed_y, seconds);
        place_label(hwnd, label);

        if (label.offset_x || label.offset_y || label.speed_x || label.speed_y) moving = true;
    }

    if (!moving) {
        labels_gliding = false;
        KillTimer(main_hwnd, LABEL_TIMER_ID);
    }

    SetThreadDpiAwarenessContext(old_dpi);
}

void step_label_glide() {
    if (!labels_gliding) return;

    ULONGLONG now = now_us();
    double seconds = min((now - label_step_time) / 1000000.0, 0.05);
    label_step_time = now;

    step_labels(seconds);
}

void show_screen_labels(const std::vector<ScreenLabel>& labels) {
    // positions from UI Automation are real pixels, so the labels must use them too
    auto old_dpi = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    while (label_windows.size() < labels.size()) {
        HWND hwnd = CreateWindowEx(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
            LABEL_CLASS, L"", WS_POPUP,
            0, 0, 1, 1,
            nullptr, nullptr, GetModuleHandle(NULL), nullptr
        );
        if (!hwnd) break;

        // Keep decrypted text out of screenshots and screen sharing, or don't show it
        if (!SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)) {
            DestroyWindow(hwnd);
            break;
        }

        label_windows.push_back(hwnd);
    }

    auto looks_same = [](const ScreenLabel& a, const ScreenLabel& b) {
        return a.text == b.text && a.color == b.color && a.back == b.back && a.app == b.app &&
            a.cleartext == b.cleartext &&
            a.rect.right - a.rect.left == b.rect.right - b.rect.left &&
            a.rect.bottom - a.rect.top == b.rect.bottom - b.rect.top;
    };

    // Keep each message in the window already showing it: that only needs a move, not a redraw
    std::vector<HWND> assigned(labels.size(), nullptr);
    std::vector<HWND> available = label_windows;

    // top to bottom, so identical messages keep their order
    std::sort(available.begin(), available.end(), [](HWND a, HWND b) {
        auto x = screen_labels.find(a), y = screen_labels.find(b);
        if (x == screen_labels.end() || y == screen_labels.end())
            return x != screen_labels.end() && y == screen_labels.end();
        return x->second.rect.top < y->second.rect.top;
    });

    for (size_t i = 0; i < labels.size(); i++) {
        for (auto it = available.begin(); it != available.end(); ++it) {
            auto shown = screen_labels.find(*it);
            if (shown == screen_labels.end() || !looks_same(shown->second, labels[i])) continue;

            assigned[i] = *it;
            available.erase(it);
            break;
        }
    }

    // Labels that are already showing glide from where they are now. New ones join the same
    // movement, so everything scrolls together.
    ScreenLabel motion;

    auto same_place = [](const ScreenLabel& a, const ScreenLabel& b) {
        return EqualRect(&a.window, &b.window);
    };

    for (size_t i = 0; i < labels.size(); i++) {
        if (!assigned[i]) continue;

        ScreenLabel& shown = screen_labels[assigned[i]];
        ScreenLabel next = labels[i];

        // when the app's window itself moves, stay attached to it
        if (same_place(shown, next)) {
            next.offset_x = shown.offset_x + (shown.rect.left - next.rect.left);
            next.offset_y = shown.offset_y + (shown.rect.top - next.rect.top);
            next.speed_x = shown.speed_x;
            next.speed_y = shown.speed_y;

            if (next.offset_x || next.offset_y) motion = next;
        }

        shown = next;
    }

    for (size_t i = 0; i < labels.size(); i++) {
        bool redraw = !assigned[i];

        if (redraw) {
            if (available.empty()) break;
            assigned[i] = available.back();
            available.pop_back();
            leave_label(assigned[i]); // it is about to show something else

            ScreenLabel next = labels[i];
            if (same_place(motion, next)) {
                next.offset_x = motion.offset_x;
                next.offset_y = motion.offset_y;
                next.speed_x = motion.speed_x;
                next.speed_y = motion.speed_y;
            }
            screen_labels[assigned[i]] = next;
        }

        HWND hwnd = assigned[i];
        const ScreenLabel& label = screen_labels[hwnd];

        place_label(hwnd, label);
        if (redraw) render_label(hwnd, label);
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);

        if (label.offset_x || label.offset_y) start_label_glide();
    }

    for (HWND hwnd : available) {
        if (!screen_labels.count(hwnd)) continue;

        leave_label(hwnd);
        screen_labels.erase(hwnd);
        label_layouts.erase(hwnd);
        ShowWindow(hwnd, SW_HIDE);
    }

    SetThreadDpiAwarenessContext(old_dpi);
}

void update_screen_labels() {
    std::vector<ScreenHit> hits;

    if (screen_mode) {
        std::lock_guard<std::mutex> lock(screen_mutex);
        hits = screen_hits;
    }

    show_screen_labels(build_screen_labels(hits));
}

// Who the messages showing in app are from or to. The lowest one on screen wins, since chats
// put the newest last. Contacts go first, so a stranger can't push in front of them.
std::string find_screen_peer(HWND app, bool& others, bool prefer_selected = false) {
    std::vector<ScreenHit> hits;
    others = false;

    if (!screen_mode || !app) return "";
    {
        std::lock_guard<std::mutex> lock(screen_mutex);
        hits = screen_hits;
    }

    std::stable_sort(hits.begin(), hits.end(), [](const ScreenHit& a, const ScreenHit& b) {
        return a.rect.bottom < b.rect.bottom;
    });

    std::string contact, stranger;
    std::map<std::string, bool> seen;

    for (auto& hit : hits) {
        if (hit.app != app) continue;

        for (auto& key : get_screen_text(hit.text).peers) {
            seen[key] = true;
            (known_peers.count(key) ? contact : stranger) = key;
        }
    }

    others = seen.size() > 1;
    if (prefer_selected && has_target && seen.count(active_peer_key)) return active_peer_key;
    return contact.empty() ? stranger : contact;
}

void show_not_encrypted() {
    overlay_segments = {
        { L"Not encrypted: no contact is selected.", true },
        { L"Your text is still on the clipboard as it was. Pick a contact in Tyst, then copy it again.", false }
    };
    show_overlay();
}

// Handles text copied in app. Returns what to replace it with, or nothing to leave it alone.
std::string process_copied_text(const std::string& text, HWND app) {
    if (has_target) return encrypt_message(text);

    // a question is already open, it applies to the latest copy
    if (!suggested_peer_key.empty()) {
        suggested_text = text;
        return "";
    }

    std::string key = pending_peer_key.empty() ? find_screen_peer(app, suggested_others) : "";

    if (key.empty() || key == declined_peer_key) {
        show_not_encrypted();
        return "";
    }

    suggested_peer_key = key;
    suggested_text = text;
    suggested_app = app;

    if (!PostMessage(main_hwnd, WM_TYST_SUGGEST_PEER, 0, 0)) {
        suggested_peer_key.clear();
        show_not_encrypted();
    }

    return "";
}

std::wstring new_peer_prompt(const std::string& key) {
    return L"Add new contact " + peer_display_name(key) + L" and encrypt to them?\n\n"
        L"Anyone can post a key. Check with the person, over a call or face to face, "
        L"that their Tyst window shows this same code.";
}

// Asks about the person on screen. True if they are now the selected contact.
bool ask_suggested_peer(HWND owner) {
    std::string key = suggested_peer_key;
    bool known = known_peers.count(key) != 0;

    std::wstring prompt = known
        ? std::wstring(has_target ? L"Someone else is selected in Tyst." : L"No contact is selected.")
            + L" You are reading messages with " + peer_display_name(key) + L".\n\nEncrypt to them?"
        : new_peer_prompt(key);

    if (suggested_others)
        prompt += L"\n\nThere are messages with other people on screen too. "
            L"To pick someone else, press Cancel and choose them in Tyst.";

    prompt += suggested_text.empty()
        ? L"\n\nNothing has been sent. After OK, press Enter again to send."
        : L"\n\nWhat you copied is not encrypted until you press OK.";

    int answer = MessageBoxW(owner, prompt.c_str(),
        known ? L"Tyst - choose contact" : L"Tyst - new contact",
        MB_OKCANCEL | MB_DEFBUTTON2 | MB_TOPMOST | (known ? MB_ICONQUESTION : MB_ICONWARNING));

    suggested_peer_key.clear();

    if (answer != IDOK) {
        declined_peer_key = key;
        return false;
    }

    if (!known) known_peers[key] = PeerInfo{ key, L"" };

    if (!known) pq_adopt_card(key);
    set_active_peer(key);
    return true;
}

// Encrypt on Enter: the part that types. Runs on its own thread, so Tyst stays responsive.

void press_key(WORD key, bool ctrl) {
    std::vector<INPUT> inputs;
    auto add = [&](WORD vk, DWORD flags) {
        INPUT input{};
        input.type = INPUT_KEYBOARD;
        input.ki.wVk = vk;
        input.ki.wScan = (WORD)MapVirtualKey(vk, MAPVK_VK_TO_VSC);
        input.ki.dwFlags = flags;
        inputs.push_back(input);
    };

    if (ctrl) add(VK_CONTROL, 0);
    add(key, 0);
    add(key, KEYEVENTF_KEYUP);
    if (ctrl) add(VK_CONTROL, KEYEVENTF_KEYUP);

    SendInput((UINT)inputs.size(), inputs.data(), sizeof(INPUT));
}

std::wstring range_text(IUIAutomationTextRange* range) {
    BSTR value = nullptr;
    if (!range || FAILED(range->GetText(-1, &value)) || !value) return L"";

    std::wstring text(value, SysStringLen(value));
    SysFreeString(value);
    return text;
}

const wchar_t EMBEDDED_OBJECT = 0xFFFC; // stands for an image and such, and for an empty box

// For comparing: apps add their own line breaks and placeholders
std::wstring without_spaces(const std::wstring& text) {
    std::wstring out;
    for (wchar_t c : text)
        if (!iswspace(c) && c != 0xA0 && c != 0x200B && c != 0xFEFF && c != EMBEDDED_OBJECT) out += c;
    return out;
}

// True if there is nothing but encrypted blocks
bool is_only_encrypted(const std::wstring& wtext) {
    std::string text = wstring_to_utf8(wtext);
    size_t pos = 0;
    bool any = false;

    while ((pos = text.find_first_not_of(" \t\r\n", pos)) != std::string::npos) {
        if (text.compare(pos, PREFIX.size(), PREFIX) != 0) return false;

        size_t end = text.find_first_of(" \t\r\n", pos);
        if (end == std::string::npos) end = text.size();

        std::vector<unsigned char> data = base64_decode(text.substr(pos + PREFIX.size(), end - pos - PREFIX.size()));
        bool key = data.size() == crypto_box_PUBLICKEYBYTES || is_card(data);
        bool message = data.size() > crypto_box_PUBLICKEYBYTES + crypto_box_NONCEBYTES + crypto_box_MACBYTES;
        if (!key && !message) return false;

        any = true;
        pos = end;
    }
    return any;
}

void set_own_clipboard(const std::wstring& text) {
    set_clipboard_text(text);
    own_clipboard_change = GetClipboardSequenceNumber();
}

// Replaces the text in the focused box with its encrypted form and presses Enter, or Ctrl+Enter
// if that was used, since apps differ in which one sends. It is
// pressed only after reading the box back and finding exactly the encrypted text in it.
EnterResult encrypt_and_send(HWND app, const std::string& peer, bool ctrl) {
    auto wait_until = [](DWORD timeout, auto condition) {
        ULONGLONG end = GetTickCount64() + timeout;
        while (true) {
            if (condition()) return true;
            if (GetTickCount64() >= end) return false;
            Sleep(15);
        }
    };

    // keys still held down would change what the ones pressed here do
    if (!wait_until(3000, [] {
        for (int key : { VK_RETURN, VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN })
            if (GetAsyncKeyState(key) < 0) return false;
        return true;
    })) return EnterResult::Busy;

    ComPtr<IUIAutomation> uia;
    ComPtr<IUIAutomationElement> box;
    ComPtr<IUIAutomationTextPattern> pattern;
    RECT rect;
    if (!create_automation(uia) || !get_text_box(uia.Get(), box, pattern, rect)) return EnterResult::Unreadable;

    // never type into anything but the box we started with
    auto still_there = [&] {
        ComPtr<IUIAutomationElement> focused;
        BOOL same = FALSE;
        return GetForegroundWindow() == app &&
            SUCCEEDED(uia->GetFocusedElement(&focused)) && focused &&
            SUCCEEDED(uia->CompareElements(box.Get(), focused.Get(), &same)) && same &&
            GetForegroundWindow() == app;
    };

    auto read_box = [&](std::wstring& text) {
        ComPtr<IUIAutomationTextRange> range;
        if (FAILED(pattern->get_DocumentRange(&range)) || !range) return false;
        text = range_text(range.Get());
        return true;
    };

    auto read_selection = [&] {
        std::wstring text;
        ComPtr<IUIAutomationTextRangeArray> ranges;
        int count = 0;
        if (FAILED(pattern->GetSelection(&ranges)) || !ranges) return text;

        ranges->get_Length(&count);
        for (int i = 0; i < count; i++) {
            ComPtr<IUIAutomationTextRange> range;
            if (SUCCEEDED(ranges->GetElement(i, &range))) text += range_text(range.Get());
        }
        return text;
    };

    // Give the key back to the app, then press it if the box still has exactly this in it
    auto send = [&](const std::wstring& expected) {
        if (!SendMessage(main_hwnd, WM_TYST_RELEASE_ENTER, 0, 0)) return EnterResult::Busy;
        if (!still_there()) return EnterResult::Changed;

        std::wstring now;
        if (!read_box(now) || without_spaces(now) != expected) return EnterResult::NotConfirmed;
        press_key(VK_RETURN, ctrl);
        Sleep(100);
        return EnterResult::Sent;
    };

    std::wstring content;
    if (!still_there()) return EnterResult::Changed;
    if (!read_box(content)) return EnterResult::Unreadable;

    if (without_spaces(content).empty() || is_only_encrypted(content)) return send(without_spaces(content));
    if (content.find(to_wstring(PREFIX)) != std::wstring::npos) return EnterResult::Mixed;
    if (content.find(EMBEDDED_OBJECT) != std::wstring::npos) return EnterResult::Unreadable;

    // what is selected is what pasting will replace, so that is what gets encrypted
    press_key('A', true);

    std::wstring text;
    if (!wait_until(600, [&] {
        std::wstring now;
        text = read_selection();
        return read_box(now) && !without_spaces(text).empty() && without_spaces(text) == without_spaces(now);
    })) return EnterResult::Unreadable;

    for (wchar_t& c : text) if (c == 0xA0) c = L' ';

    std::wstring encrypted = to_wstring(encrypt_for(peer, wstring_to_utf8(text)));
    if (encrypted.empty()) return EnterResult::Unreadable;

    std::wstring previous = get_clipboard_text();
    set_own_clipboard(encrypted);

    // another program may have taken or changed the clipboard
    bool ready = get_clipboard_text() == encrypted;
    if (!ready || !still_there()) {
        if (!previous.empty()) set_own_clipboard(previous);
        return ready ? EnterResult::Changed : EnterResult::Busy;
    }

    press_key('V', true);

    // It has to stay that way for a moment: the app may still be changing the text, or the
    // user may still be typing
    ULONGLONG correct_since = 0;
    bool confirmed = wait_until(1500, [&] {
        std::wstring now;
        if (!read_box(now) || without_spaces(now) != encrypted) {
            correct_since = 0;
            return false;
        }
        if (!correct_since) correct_since = GetTickCount64();
        return GetTickCount64() - correct_since >= 200;
    });

    EnterResult result = confirmed ? send(encrypted) : EnterResult::NotConfirmed;

    if (result == EnterResult::NotConfirmed) set_own_clipboard(text); // so nothing typed gets lost
    else if (!previous.empty()) set_own_clipboard(previous);
    return result;
}

void enter_thread_main(HWND app, std::string peer, bool ctrl) {
    EnterResult result = EnterResult::Unreadable;

    if (SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) {
        result = encrypt_and_send(app, peer, ctrl);
        CoUninitialize();
    }
    PostMessage(main_hwnd, WM_TYST_ENTER_DONE, (WPARAM)result, 0);
}

// Encrypt on Enter: the part that decides (UI thread)

HWND enter_badge = nullptr;

// Shows above the text box what Enter will do. The caution is added in red.
void show_enter_badge(const ComposeBox& box, std::wstring text, bool warning, const std::wstring& caution = L"") {
    int caution_start = (int)text.size();
    text += caution;

    auto old_dpi = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    if (!enter_badge) {
        enter_badge = CreateWindowEx(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT,
            LABEL_CLASS, L"", WS_POPUP, 0, 0, 1, 1,
            nullptr, nullptr, GetModuleHandle(NULL), nullptr
        );
        SetWindowDisplayAffinity(enter_badge, WDA_EXCLUDEFROMCAPTURE);
    }

    UINT dpi = GetDpiForWindow(box.app);
    int width = text_size(create_text(text, MulDiv(16, dpi, 96), 10000, false).Get()).cx + 2 * (LABEL_GROW_X + 2) + 2;

    int height = MulDiv(26, dpi, 96);
    int gap = MulDiv(8, dpi, 96);

    ScreenLabel badge;
    badge.text = text;
    badge.back = RGB(28, 28, 30);
    badge.color = warning ? RGB(255, 95, 95) : RGB(0, 220, 130);
    if (!caution.empty()) badge.cleartext.push_back({ caution_start, (int)text.size() });

    // lined up with the right side of the box, but not outside the window
    RECT window = box.rect;
    GetWindowRect(box.app, &window);
    int left = max((int)window.left, (int)box.rect.right - width);
    badge.rect = { left, box.rect.top - gap - height, left + width, box.rect.top - gap };

    SetWindowPos(enter_badge, HWND_TOPMOST, badge.rect.left, badge.rect.top, width, height, SWP_NOACTIVATE);
    render_label(enter_badge, badge);
    ShowWindow(enter_badge, SW_SHOWNOACTIVATE);

    SetThreadDpiAwarenessContext(old_dpi);
}

// True if a message Tyst can open starts above the box. Chats have the box at the bottom, so
// this leaves out search boxes at the top.
bool is_below_message(const ComposeBox& box) {
    std::vector<ScreenHit> hits;
    {
        std::lock_guard<std::mutex> lock(screen_mutex);
        hits = screen_hits;
    }

    for (auto& hit : hits) {
        if (hit.app == box.app && hit.rect.top < box.rect.top && get_screen_text(hit.text).opened)
            return true;
    }
    return false;
}

void release_enter() {
    if (enter_claimed) {
        UnregisterHotKey(main_hwnd, ENTER_HOTKEY_ID);
        UnregisterHotKey(main_hwnd, CTRL_ENTER_HOTKEY_ID);
    }
    enter_claimed = false;
}

// Both keys or neither, so the green note never covers only one of them
void claim_enter() {
    if (enter_claimed) return;
    if (!RegisterHotKey(main_hwnd, ENTER_HOTKEY_ID, MOD_NOREPEAT, VK_RETURN)) return;

    enter_claimed = RegisterHotKey(main_hwnd, CTRL_ENTER_HOTKEY_ID, MOD_NOREPEAT | MOD_CONTROL, VK_RETURN) != 0;
    if (!enter_claimed) UnregisterHotKey(main_hwnd, ENTER_HOTKEY_ID);
}

// Message boxes are at the bottom of a window. Leaves out search boxes, dialogs and editors.
bool looks_like_message_box(const ComposeBox& box) {
    RECT window;
    wchar_t name[16] = L"";
    GetClassNameW(box.app, name, 16);
    if (wcscmp(name, L"#32770") == 0 || !GetWindowRect(box.app, &window)) return false;

    return (box.rect.top + box.rect.bottom) / 2 > window.top + (window.bottom - window.top) * 6 / 10;
}

bool is_in_lower_half(const ComposeBox& box) {
    RECT window;
    return GetWindowRect(box.app, &window) && box.rect.bottom > (window.top + window.bottom) / 2;
}

// Decides who Enter encrypts to in this box. Empty if it is left alone.
std::string choose_enter_peer(const ComposeBox& box, bool& confirm) {
    confirm = false;
    if (!box.app) return "";

    bool others = false;
    std::string visible = is_below_message(box) ? find_screen_peer(box.app, others, true) : "";

    if (!visible.empty()) {
        plain_chats.erase(box.app);
        if (visible == declined_peer_key) return "";
        if (known_peers.count(visible)) seen_chats[box.app] = { visible, box.title };
        return visible;
    }

    // no message in view: scrolled away, or a different chat
    auto plain = plain_chats.find(box.app);
    if (plain != plain_chats.end() && plain->second == box.title) return "";

    std::string peer;
    auto seen = seen_chats.find(box.app);

    if (seen != seen_chats.end() && known_peers.count(seen->second.peer) && is_in_lower_half(box)) {
        peer = seen->second.peer;
        confirm = seen->second.title != box.title;
    }
    else if (has_target && looks_like_message_box(box)) {
        peer = active_peer_key;
        confirm = true;
    }

    return peer == declined_peer_key ? "" : peer;
}

void update_enter_key() {
    if (enter_sending) return; // keep it claimed until the message is out

    ComposeBox box;
    if (enter_mode) {
        std::lock_guard<std::mutex> lock(screen_mutex);
        box = screen_compose;
    }

    // apps sometimes lose track of the box for a moment: don't let Enter through right away
    if (box.app) enter_box_seen = GetTickCount64();
    else if (enter_mode && enter_claimed && GetForegroundWindow() == enter_app &&
        GetTickCount64() - enter_box_seen < 500) {
        SetTimer(main_hwnd, ENTER_TIMER_ID, 150, NULL);
        return;
    }

    enter_peer = choose_enter_peer(box, enter_confirm);
    enter_app = box.app;
    enter_title = box.title;

    if (enter_peer.empty()) {
        release_enter();

        // say so, or a missing green note is easily overlooked
        if (box.app && looks_like_message_box(box)) show_enter_badge(box, L"Enter is NOT encrypted", true);
        else if (enter_badge) ShowWindow(enter_badge, SW_HIDE);
        return;
    }

    claim_enter();

    std::wstring name = peer_display_name(enter_peer);
    bool selected = has_target && enter_peer == active_peer_key;

    if (!enter_claimed) show_enter_badge(box, L"Enter is NOT encrypted", true);
    else if (enter_confirm) show_enter_badge(box, L"Enter asks first", false);
    else if (selected) show_enter_badge(box, L"Enter encrypts to " + name, false, L" · Send button doesn't");
    else show_enter_badge(box, L"Enter asks about " + name, false);
}

void show_enter_problem(EnterResult result) {
    std::wstring reason;

    switch (result) {
    case EnterResult::Busy: reason = L"The keyboard or clipboard was busy. Let go of Ctrl and Enter right after pressing them."; break;
    case EnterResult::Changed: reason = L"The text box or window changed."; break;
    case EnterResult::Mixed: reason = L"The box has both encrypted and normal text."; break;
    case EnterResult::NotConfirmed:
        reason = L"The encrypted text did not end up in the box as expected. What you wrote is on the clipboard, not encrypted.";
        break;
    default: reason = L"Tyst could not read everything in the box, for example an image."; break;
    }

    overlay_segments = { { L"Not sent.", true }, { reason, false } };
    show_overlay();
}

// Enter was pressed in a chat without encrypted messages in view
void ask_unseen_chat(HWND owner) {
    std::string key = suggested_peer_key;
    HWND app = suggested_app;
    std::wstring title = enter_title;

    std::wstring prompt = L"No encrypted message is in view, so Tyst can't tell who is in this chat.\n\n"
        L"Encrypt to " + peer_display_name(key) + L"?\n\n"
        L"Yes: encrypt here\nNo: send normal text here\nCancel: do nothing\n\n"
        L"Nothing has been sent. After Yes or No, press Enter again to send.";

    int answer = MessageBoxW(owner, prompt.c_str(), L"Tyst - encrypt here?",
        MB_YESNOCANCEL | MB_DEFBUTTON3 | MB_TOPMOST | MB_ICONQUESTION);

    suggested_peer_key.clear();

    if (answer == IDYES && known_peers.count(key)) {
        if (!has_target || key != active_peer_key) set_active_peer(key);
        seen_chats[app] = { key, title };
    }
    else if (answer == IDNO) {
        plain_chats[app] = title;
    }

    if (IsWindow(app)) SetForegroundWindow(app);
    update_enter_key();
}

void on_enter_pressed(bool ctrl) {
    // a message is going out or a question is open
    if (enter_sending || !suggested_peer_key.empty() || !pending_peer_key.empty()) return;

    // another window came to the front just now: the key belongs to that one
    if (GetForegroundWindow() != enter_app) {
        release_enter();
        press_key(VK_RETURN, ctrl);
        SetTimer(main_hwnd, ENTER_TIMER_ID, 100, NULL);
        return;
    }

    if (enter_confirm) {
        suggested_peer_key = enter_peer;
        suggested_text.clear();
        suggested_app = enter_app;
        if (!PostMessage(main_hwnd, WM_TYST_CONFIRM_CHAT, 0, 0)) suggested_peer_key.clear();
        return;
    }

    if (!has_target || enter_peer != active_peer_key) {
        bool others = false;
        find_screen_peer(enter_app, others);

        suggested_peer_key = enter_peer;
        suggested_text.clear();
        suggested_app = enter_app;
        suggested_others = others;
        if (!PostMessage(main_hwnd, WM_TYST_SUGGEST_PEER, 0, 0)) suggested_peer_key.clear();
        return;
    }

    enter_sending = true;
    if (enter_thread.joinable()) enter_thread.join();
    enter_thread = std::thread(enter_thread_main, enter_app, enter_peer, ctrl);
}

void toggle_screen_mode() {
    declined_peer_key.clear();
    if (screen_mode) enter_mode = false; // can't work without it

    {
        std::lock_guard<std::mutex> lock(screen_mutex);
        screen_hits.clear();
    }

    screen_texts.clear();
    screen_mode = !screen_mode;
    SetEvent(screen_wake);
    update_screen_labels();
    update_enter_key();
    save_settings();
}

void explain_enter_mode() {
    if (enter_explained) return;

    MessageBoxW(main_hwnd,
        L"Send with Enter or Ctrl+Enter only.\n\n"
        L"The app's own Send button sends normal text that anyone in the chat can read.\n\n"
        L"Look at the note above the text box before you send. Only green means Enter is encrypted.",
        L"Tyst - Encrypt on Enter", MB_OK | MB_TOPMOST | MB_ICONWARNING);

    enter_explained = true;
    save_settings();
}

void toggle_enter_mode() {
    if (!enter_mode) explain_enter_mode();

    enter_mode = !enter_mode;
    plain_chats.clear();
    declined_peer_key.clear();

    if (enter_mode && !screen_mode) toggle_screen_mode();
    update_enter_key();
    save_settings();
}

#pragma endregion


#pragma region window_procs
// Win procs

LRESULT CALLBACK EditProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {

    if (msg == WM_KEYDOWN) {

        if (wParam == VK_RETURN) {
            SendMessage(GetParent(hwnd), WM_COMMAND,
                MAKEWPARAM(0, EN_KILLFOCUS),
                (LPARAM)hwnd);
            return 0;
        }

        if (wParam == VK_ESCAPE) {
            DestroyWindow(hwnd);
            active_edit = nullptr;
            return 0;
        }
    }

    return CallWindowProc(original_edit_proc, hwnd, msg, wParam, lParam);
}

// Window rendering

// Shortens the name if there is too little room, never the code: that is what tells contacts apart
void draw_contact(HDC hdc, RECT rect, const std::wstring& name, const std::wstring& code,
    COLORREF name_color, COLORREF code_color) {

    const int gap = 8;
    ComPtr<IDWriteTextLayout> name_text = create_text(name, 16, 10000, false);
    ComPtr<IDWriteTextLayout> code_text = create_text(code, 16, 10000, false);
    if (!name_text || !code_text) return;

    int room = rect.right - rect.left - gap - text_size(code_text.Get()).cx;
    int name_width = text_size(name_text.Get()).cx;

    if (name_width > room) {
        name_width = max(room, 0);

        DWRITE_TRIMMING trimming = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
        ComPtr<IDWriteInlineObject> dots;
        text_system().write->CreateEllipsisTrimmingSign(name_text.Get(), &dots);
        name_text->SetMaxWidth((float)name_width);
        name_text->SetTrimming(&trimming, dots.Get());
    }

    draw_on(hdc, rect, [&](ID2D1RenderTarget* target) {
        draw_text(target, name_text.Get(), (float)rect.left, (float)rect.top, name_color);
        draw_text(target, code_text.Get(), (float)(rect.left + name_width + gap), (float)rect.top, code_color);
    });
}

void drag_slider(HWND hwnd, int x) {
    int width = slider_rect.right - slider_rect.left;
    set_box_opacity((x - slider_rect.left) * 100 / width);
    InvalidateRect(hwnd, NULL, FALSE);
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {

    case WM_PAINT: {
        // Create font
        HFONT font = create_app_font(16);

        PAINTSTRUCT ps;
        HDC window_dc = BeginPaint(hwnd, &ps);

        // Draw everything off screen and copy it over in one go, or changes flicker
        RECT client;
        GetClientRect(hwnd, &client);
        HDC hdc = CreateCompatibleDC(window_dc);
        BITMAPINFO bitmap_info{};
        bitmap_info.bmiHeader = { sizeof(BITMAPINFOHEADER), client.right, -client.bottom, 1, 32, BI_RGB };
        void* bits = nullptr;
        HBITMAP buffer = CreateDIBSection(window_dc, &bitmap_info, DIB_RGB_COLORS, &bits, NULL, 0);
        HGDIOBJ oldBuffer = SelectObject(hdc, buffer);

        HFONT oldFont = (HFONT)SelectObject(hdc, font);


        SetGraphicsMode(hdc, GM_ADVANCED);

        // background
        HBRUSH brush = CreateSolidBrush(RGB(28, 28, 30));
        FillRect(hdc, &ps.rcPaint, brush);
        DeleteObject(brush);

        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, font);

        // title
        SetTextColor(hdc, RGB(255, 255, 255));
        std::wstring title = L"Tyst v0.1.5 [" + instance_id + L"]";
        TextOutW(hdc, 20, 20, title.c_str(), static_cast<int>(title.length()));

        // status dot
        HPEN pen = CreatePen(PS_NULL, 0, 0);
        HBRUSH dotBrush = CreateSolidBrush(
            g_enabled ? RGB(0, 200, 120) : RGB(120, 120, 120)
        );

        // Known peers toggle sidebar button
        SetTextColor(hdc, RGB(200, 200, 255));
        DrawTextW(
            hdc,
            sidebar_open ? L"◀" : L"▶",
            -1,
            &sidebar_toggle_rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE
        );


        HPEN oldPen = (HPEN)SelectObject(hdc, pen);
        HBRUSH oldBrush = (HBRUSH)SelectObject(hdc, dotBrush);

        Ellipse(hdc, 20, 60, 34, 74);

        SelectObject(hdc, oldPen);
        SelectObject(hdc, oldBrush);

        DeleteObject(dotBrush);
        DeleteObject(pen);

        // status text
        SetTextColor(hdc, g_enabled ? RGB(0, 200, 120) : RGB(160, 160, 160));

        std::wstring status = g_enabled ? L"Enabled" : L"Disabled";
        TextOutW(hdc, 50, 58, status.c_str(), static_cast<int>(status.length()));

        // screen mode switch
        SetTextColor(hdc, screen_mode ? RGB(0, 200, 120) : RGB(160, 160, 160));
        DrawTextW(hdc, screen_mode ? L"Screen: on" : L"Screen: off", -1, &screen_rect,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

        SetTextColor(hdc, RGB(180, 180, 180));
        RECT contact_rect = { 50, 75, 250, 95 };

        if (has_target) {
            auto it = known_peers.find(active_peer_key);
            std::wstring name = it == known_peers.end() || it->second.nickname.empty()
                ? L"Unnamed" : it->second.nickname;
            std::wstring code = L"[" + fingerprint_from_key((const unsigned char*)active_peer_key.data()) + L"]" + pq_tag(active_peer_key);

            draw_contact(hdc, contact_rect, L"→ " + name, code, RGB(180, 180, 180), RGB(180, 180, 180));
        }
        else {
            DrawTextW(hdc, L"→ No contact selected.", -1, &contact_rect, DT_SINGLELINE | DT_NOPREFIX);
        }

        // border
        int padding = 2;

        HBRUSH nullBrush = (HBRUSH)GetStockObject(NULL_BRUSH);
        SelectObject(hdc, nullBrush);

        // outer
        HPEN outerPen = CreatePen(PS_SOLID, 3, RGB(90, 60, 180));
        HPEN oldOuter = (HPEN)SelectObject(hdc, outerPen);

        RoundRect(hdc, padding, padding, 260 - padding, WINDOW_HEIGHT - padding, 18, 18);

        SelectObject(hdc, oldOuter);
        DeleteObject(outerPen);

        // inner
        HPEN innerPen = CreatePen(PS_SOLID, 1, RGB(140, 80, 255));
        HPEN oldInner = (HPEN)SelectObject(hdc, innerPen);

        RoundRect(
            hdc,
            padding + 1,
            padding + 1,
            260 - padding - 1,
            WINDOW_HEIGHT - padding - 1,
            16,
            16
        );

        SelectObject(hdc, oldInner);
        DeleteObject(innerPen);



        // copy button

        // color
        COLORREF btnColor = copy_hover
            ? RGB(65, 65, 85)   // hover
            : RGB(45, 45, 55);  // normal

        HBRUSH btnBrush = CreateSolidBrush(btnColor);
        HPEN nullPen = CreatePen(PS_NULL, 0, 0);

        // fill
        HBRUSH oldBtnBrush = (HBRUSH)SelectObject(hdc, btnBrush);
        HPEN oldBtnPen = (HPEN)SelectObject(hdc, nullPen);

        RoundRect(
            hdc,
            copykey_rect.left,
            copykey_rect.top,
            copykey_rect.right,
            copykey_rect.bottom,
            10, 10
        );

        // restore before outline draw
        SelectObject(hdc, oldBtnBrush);
        SelectObject(hdc, oldBtnPen);

        DeleteObject(btnBrush);
        DeleteObject(nullPen);

        // outline
        HPEN outlinePen = CreatePen(PS_SOLID, 1, RGB(160, 80, 255)); // same as inner border
        HPEN oldOutline = (HPEN)SelectObject(hdc, outlinePen);

        HBRUSH hollow = (HBRUSH)GetStockObject(NULL_BRUSH);
        HBRUSH oldHollow = (HBRUSH)SelectObject(hdc, hollow);

        RoundRect(
            hdc,
            copykey_rect.left,
            copykey_rect.top,
            copykey_rect.right,
            copykey_rect.bottom,
            10, 10
        );

        // restore
        SelectObject(hdc, oldOutline);
        SelectObject(hdc, oldHollow);

        DeleteObject(outlinePen);

        // box opacity slider
        SetTextColor(hdc, RGB(180, 180, 180));

        RECT box_label = { 20, slider_rect.top, slider_rect.left, slider_rect.bottom };
        DrawTextW(hdc, L"Box", -1, &box_label, DT_VCENTER | DT_SINGLELINE);

        RECT box_value = { slider_rect.right, slider_rect.top, 240, slider_rect.bottom };
        std::wstring percent = std::to_wstring(box_opacity) + L"%";
        DrawTextW(hdc, percent.c_str(), -1, &box_value, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

        int slider_y = (slider_rect.top + slider_rect.bottom) / 2;
        int knob_x = slider_rect.left + (slider_rect.right - slider_rect.left) * box_opacity / 100;

        auto draw_track = [&](int from, int to, COLORREF color) {
            HPEN track = CreatePen(PS_SOLID, 3, color);
            HPEN old_track = (HPEN)SelectObject(hdc, track);
            MoveToEx(hdc, from, slider_y, NULL);
            LineTo(hdc, to, slider_y);
            SelectObject(hdc, old_track);
            DeleteObject(track);
        };
        draw_track(slider_rect.left, slider_rect.right, RGB(65, 65, 85));
        draw_track(slider_rect.left, knob_x, RGB(140, 80, 255));

        HBRUSH knob = CreateSolidBrush(RGB(220, 220, 255));
        HBRUSH old_knob = (HBRUSH)SelectObject(hdc, knob);
        HPEN old_knob_pen = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));
        Ellipse(hdc, knob_x - 6, slider_y - 6, knob_x + 7, slider_y + 7);
        SelectObject(hdc, old_knob_pen);
        SelectObject(hdc, old_knob);
        DeleteObject(knob);

        // encrypt on Enter switch
        SetTextColor(hdc, RGB(180, 180, 180));
        DrawTextW(hdc, L"Encrypt on Enter", -1, &enter_rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SetTextColor(hdc, enter_mode ? RGB(0, 200, 120) : RGB(160, 160, 160));
        DrawTextW(hdc, enter_mode ? L"on" : L"off", -1, &enter_rect, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

        // btn text
        SetTextColor(hdc, RGB(220, 220, 255));

        std::wstring btnText = L"Copy own public key";
        if (GetTickCount() - copy_feedback_time < 1000) {
            btnText = L"Copied!";
        }

        // center text manually
        RECT textRect = copykey_rect;

        DrawTextW(
            hdc,
            btnText.c_str(),
            -1,
            &textRect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE
        );


        if (sidebar_open) {

            int x_start = 260 + 15; // padd
            int y = 20 - sidebar_scroll;

            for (auto& [key, peer] : known_peers) {

                std::wstring name = peer.nickname.empty()
                    ? L"Unnamed"
                    : peer.nickname;

                std::wstring fp = fingerprint_from_key(
                    (const unsigned char*)key.data()
                );

                std::wstring fp_text = L"[" + fp + L"]" + pq_tag(key);

                // selected = highlighted
                COLORREF name_color = key == active_peer_key ? RGB(0, 200, 120) : RGB(255, 255, 255);

                RECT row = { x_start, y, x_start + sidebar_width - 30, y + 20 };
                draw_contact(hdc, row, name, fp_text, name_color, RGB(160, 100, 255));

                // underline
                HPEN pen = CreatePen(PS_SOLID, 1, RGB(50, 50, 60));
                HPEN old = (HPEN)SelectObject(hdc, pen);

                MoveToEx(hdc, x_start, y + 22, NULL);
                LineTo(hdc, x_start + sidebar_width - 30, y + 22);

                SelectObject(hdc, old);
                DeleteObject(pen);

                y += 30;
            }
        }

        
        // cleanup
		SelectObject(hdc, oldFont);
        DeleteObject(font);

        BitBlt(window_dc, ps.rcPaint.left, ps.rcPaint.top, ps.rcPaint.right - ps.rcPaint.left,
            ps.rcPaint.bottom - ps.rcPaint.top, hdc, ps.rcPaint.left, ps.rcPaint.top, SRCCOPY);
        SelectObject(hdc, oldBuffer);
        DeleteObject(buffer);
        DeleteDC(hdc);

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_ERASEBKGND:
        return 1; // everything is painted in WM_PAINT

    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wParam;

        SetTextColor(hdc, RGB(255, 255, 255));
        SetBkColor(hdc, RGB(28, 28, 30)); // matches bg col

        static HBRUSH brush = NULL;
        if(!brush) brush = CreateSolidBrush(RGB(28, 28, 30));
        return (INT_PTR)brush;
    }

    case WM_VSCROLL:
    {
        int scrollAmount = 10;

        switch (LOWORD(wParam)) {
        case SB_LINEUP:
            sidebar_scroll -= scrollAmount;
            break;

        case SB_LINEDOWN:
            sidebar_scroll += scrollAmount;
            break;

        case SB_PAGEUP:
            sidebar_scroll -= 50;
            break;

        case SB_PAGEDOWN:
            sidebar_scroll += 50;
            break;
        }

        if (sidebar_scroll < 0)
            sidebar_scroll = 0;

        if (sidebar_scroll > sidebar_content_height)
            sidebar_scroll = sidebar_content_height;

        int visible_height = WINDOW_HEIGHT;
        int max_scroll = max(0, sidebar_content_height - visible_height);

        if (sidebar_scroll > max_scroll)
            sidebar_scroll = max_scroll;

        if (sidebar_scroll < 0)
            sidebar_scroll = 0;

        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    }

    case WM_MOUSEWHEEL:
    {
        int delta = GET_WHEEL_DELTA_WPARAM(wParam);

        sidebar_scroll -= (delta / 120) * 30;

        clamp_sidebar_scroll();

        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    }

    case WM_LBUTTONUP:
        if (slider_dragging) {
            slider_dragging = false;
            ReleaseCapture();
            save_settings();
            return 0;
        }
        break;

    case WM_CAPTURECHANGED:
        slider_dragging = false;
        break;

    case WM_MOUSEMOVE:
    {
        if (slider_dragging) {
            drag_slider(hwnd, (short)LOWORD(lParam));
            return 0;
        }

        if (!sidebar_open) break;

        int x_start = 260 + 15;
        int y = 20 - sidebar_scroll;

        POINT pt = { LOWORD(lParam), HIWORD(lParam) };

        bool hovering_peer = false;

        for (auto& [key, peer] : known_peers) {

            RECT row = { x_start, y, x_start + sidebar_width - 30, y + 25 };

            if (PtInRect(&row, pt)) {
                hovering_peer = true;
                break;
            }

            y += 30;
        }

        TOOLINFO ti;
        ZeroMemory(&ti, sizeof(ti));
        ti.cbSize = sizeof(TOOLINFO);
        ti.hwnd = hwnd;
        ti.uId = 1;

        if (hovering_peer) {
            ti.lpszText = (LPWSTR)L"Left click: encrypt to this contact\nMiddle click: copy key\nRight click: rename";
        }
        else {
            ti.lpszText = (LPWSTR)L"";
        }

        SendMessage(tooltip_hwnd, TTM_UPDATETIPTEXT, 0, (LPARAM)&ti);

        break;
    }

    case WM_COMMAND:
    {
        for (auto& [key, edit] : peer_edits) {
            if ((HWND)lParam == edit && HIWORD(wParam) == EN_CHANGE) {

                wchar_t buffer[21]; // 21 + null
                GetWindowTextW(edit, buffer, 21);

                std::wstring new_name = buffer;

                // strip
                size_t pos = new_name.find(L" (");
                if (pos != std::wstring::npos) {
                    new_name = new_name.substr(0, pos);
                }

				if (new_name.length() > 20) {
					new_name = new_name.substr(0, 20);
				}

                // trim trailing space
                while (!new_name.empty() && new_name.back() == L' ') {
                    new_name.pop_back();
                }

                if (known_peers[key].nickname != new_name) {
                    known_peers[key].nickname = new_name;
                    save_peers();

                    InvalidateRect(hwnd, NULL, TRUE);
                }
            }
        }

        if ((HWND)lParam == active_edit &&
            (HIWORD(wParam) == EN_KILLFOCUS)) {

            wchar_t buffer[21]; // 20 + null terminator
            GetWindowTextW(active_edit, buffer, 21);

            known_peers[editing_key].nickname = buffer;
            save_peers();

            if (edit_fonts.count(active_edit)) {
                DeleteObject(edit_fonts[active_edit]);
                edit_fonts.erase(active_edit);
            }

            DestroyWindow(active_edit);
            active_edit = nullptr;

            InvalidateRect(hwnd, NULL, TRUE);
        }

        break;
    }

    case WM_TIMER:
    {
        if (wParam == ENTER_TIMER_ID) {
            KillTimer(hwnd, ENTER_TIMER_ID);
            update_enter_key();
            return 0;
        }

        if (wParam == LABEL_SCROLL_TIMER_ID) {
            KillTimer(hwnd, LABEL_SCROLL_TIMER_ID);
            set_labels_click_through(false);
            return 0;
        }

        if (wParam == LABEL_TIMER_ID) {
            step_label_glide();
            return 0;
        }

        if (GetTickCount() - copy_feedback_time > 1000) {
            KillTimer(hwnd, 2);
        }

        InvalidateRect(hwnd, NULL, TRUE);
        return 0;
    }

    case WM_DESTROY:
		RemoveClipboardFormatListener(hwnd);
        KillTimer(hwnd, 2);
        PostQuitMessage(0);
        return 0;

        // allow dragging window
    case WM_LBUTTONDOWN: {
        POINT pt = { LOWORD(lParam), HIWORD(lParam) };

        if (PtInRect(&status_rect, pt)) {
            g_enabled = !g_enabled;

            InvalidateRect(hwnd, NULL, TRUE);
            return 0;
        }

        // a little outside counts too, so both ends are easy to reach
        RECT slider_area = slider_rect;
        InflateRect(&slider_area, 8, 0);
        if (PtInRect(&slider_area, pt)) {
            SetCapture(hwnd);
            slider_dragging = true;
            drag_slider(hwnd, pt.x);
            return 0;
        }

        if (PtInRect(&enter_rect, pt)) {
            toggle_enter_mode();
            InvalidateRect(hwnd, NULL, TRUE);
            return 0;
        }

        if (PtInRect(&screen_rect, pt)) {
            toggle_screen_mode();
            InvalidateRect(hwnd, NULL, TRUE);
            return 0;
        }

        if (PtInRect(&sidebar_toggle_rect, pt)) {
            sidebar_open = !sidebar_open;

            int new_width = sidebar_open ? 260 + sidebar_width : 260;

            SetWindowPos(hwnd, NULL, 0, 0, new_width, WINDOW_HEIGHT,
                SWP_NOMOVE | SWP_NOZORDER);

            update_window_region(hwnd, new_width, WINDOW_HEIGHT);

            RedrawWindow(hwnd, NULL, NULL,
                RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);

            InvalidateRect(hwnd, NULL, TRUE);
            return 0;
        }

        if (PtInRect(&copykey_rect, pt)) {

            std::string encoded = own_card();

            internal_change = true;
            set_clipboard_text(utf8_to_wstring(encoded));

            copy_feedback_time = GetTickCount();
            SetTimer(hwnd, 2, 100, NULL);
            InvalidateRect(hwnd, NULL, TRUE);

            return 0;
        }

        if (sidebar_open) {

            int x_start = 260 + 15;
            int y = 20 - sidebar_scroll;

            POINT pt = { LOWORD(lParam), HIWORD(lParam) };

            for (auto& [key, peer] : known_peers) {

                RECT row = { x_start, y, x_start + sidebar_width - 30, y + 25 };

                if (PtInRect(&row, pt)) {

                    set_active_peer(key);

                    return 0;
                }

                y += 30;
            }
        }

        // existing drag logic
        ReleaseCapture();
        SendMessage(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        return 0;
    }

    case WM_MBUTTONDOWN:
    {
        if (sidebar_open) {

            int x_start = 260 + 15;
            int y = 20 - sidebar_scroll;

            POINT pt = { LOWORD(lParam), HIWORD(lParam) };

            for (auto& [key, peer] : known_peers) {

                RECT row = { x_start, y, x_start + sidebar_width - 30, y + 25 };

                if (PtInRect(&row, pt)) {

                    std::string encoded = peer_card(key);

                    internal_change = true;
                    set_clipboard_text(utf8_to_wstring(encoded));

                    copy_feedback_time = GetTickCount();
                    SetTimer(hwnd, 2, 100, NULL);

                    return 0;
                }

                y += 30;
            }
        }
        return 0;
    }

    case WM_RBUTTONDOWN:
    {
        if (sidebar_open) {

            int x_start = 260 + 15;
            int y = 20 - sidebar_scroll;

            POINT pt = { LOWORD(lParam), HIWORD(lParam) };

            for (auto& [key, peer] : known_peers) {

                RECT row = { x_start, y, x_start + sidebar_width - 30, y + 25 };

                if (PtInRect(&row, pt)) {

                    // destroy old edit if exists
                    if (active_edit) {

                        if (edit_fonts.count(active_edit)) {
                            DeleteObject(edit_fonts[active_edit]);
                            edit_fonts.erase(active_edit);
                        }

                        DestroyWindow(active_edit);
                        active_edit = nullptr;
                    }

                    // create edit box
                    active_edit = CreateWindowEx(
                        0,
                        L"EDIT",
                        peer.nickname.c_str(),
                        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                        x_start,
                        y,
                        140,
                        22,
                        hwnd,
                        NULL,
                        GetModuleHandle(NULL),
                        NULL
                    );

                    SendMessage(active_edit, EM_LIMITTEXT, 20, 0);

                    original_edit_proc = (WNDPROC)SetWindowLongPtr(
                        active_edit,
                        GWLP_WNDPROC,
                        (LONG_PTR)EditProc
                    );

                    SetWindowLong(active_edit, GWL_STYLE,
                        GetWindowLong(active_edit, GWL_STYLE) & ~WS_BORDER);

                    HFONT font = create_app_font(16);

                    SendMessage(active_edit, WM_SETFONT, (WPARAM)font, TRUE);

                    edit_fonts[active_edit] = font;

                    SetFocus(active_edit);

                    editing_key = key;

                    return 0;
                }

                y += 30;
            }
        }

        return 0;
    }

        // force normal cursor
    case WM_SETCURSOR: {
        POINT pt;
        GetCursorPos(&pt);
        ScreenToClient(hwnd, &pt);

        copy_hover = PtInRect(&copykey_rect, pt);

        if (PtInRect(&status_rect, pt)) {
            SetCursor(LoadCursor(nullptr, IDC_HAND));
            return TRUE;
        }

        if (PtInRect(&screen_rect, pt) || PtInRect(&slider_rect, pt) || PtInRect(&enter_rect, pt)) {
            SetCursor(LoadCursor(nullptr, IDC_HAND));
            return TRUE;
        }

        if (PtInRect(&sidebar_toggle_rect, pt)) {
            SetCursor(LoadCursor(nullptr, IDC_HAND));
            return TRUE;
        }

        if (PtInRect(&copykey_rect, pt)) {
            SetCursor(LoadCursor(nullptr, IDC_HAND));
            return TRUE;
        }

        if (sidebar_open) {
            int x_start = 260 + 15;
            int y = 20 - sidebar_scroll;

            POINT pt;
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);

            for (auto& [key, peer] : known_peers) {
                RECT row = { x_start, y, x_start + sidebar_width - 30, y + 25 };

                if (PtInRect(&row, pt)) {
                    SetCursor(LoadCursor(nullptr, IDC_HAND));
                    return TRUE;
                }

                y += 30;
            }
        }

        SetCursor(LoadCursor(nullptr, IDC_ARROW));
        return TRUE;
    }
        // ESC closes window
    case WM_KEYDOWN:
        if (wParam == VK_ESCAPE) {
            DestroyWindow(hwnd);
            return 0;
        }
        break;

    case WM_SIZE:
    {
        int width = LOWORD(lParam);
        int height = HIWORD(lParam);

        update_window_region(hwnd, width, height);
        break;
    }


    case WM_TYST_SCREEN:
        update_screen_labels();
        update_enter_key();
        return 0;

    case WM_HOTKEY:
        if (wParam == ENTER_HOTKEY_ID || wParam == CTRL_ENTER_HOTKEY_ID)
            on_enter_pressed(wParam == CTRL_ENTER_HOTKEY_ID);
        return 0;

    case WM_TYST_RELEASE_ENTER:
        release_enter();
        return 1;

    case WM_TYST_ENTER_DONE:
        enter_sending = false;
        update_enter_key();
        if ((EnterResult)wParam != EnterResult::Sent) show_enter_problem((EnterResult)wParam);
        return 0;

    case WM_TYST_CONFIRM_CHAT:
        if (!suggested_peer_key.empty()) ask_unseen_chat(hwnd);
        return 0;

    case WM_TYST_SUGGEST_PEER: {
        if (suggested_peer_key.empty()) return 0;

        bool accepted = ask_suggested_peer(hwnd);
        std::string text = suggested_text;
        suggested_text.clear();

        // only replace it if it is still what's on the clipboard
        if (accepted && !text.empty() && wstring_to_utf8(get_clipboard_text()) == text) {
            internal_change = true;
            set_clipboard_text(utf8_to_wstring(encrypt_message(text)));
        }

        // back to the chat, ready to paste
        if (IsWindow(suggested_app)) SetForegroundWindow(suggested_app);

        update_enter_key();

        if (!accepted && text.empty()) {
            overlay_segments = {
                { L"Nothing was sent. Enter is not encrypted in this chat now.", true },
                { L"Pick a contact in Tyst to turn it on again.", false }
            };
            show_overlay();
        }
        else if (!accepted) {
            show_not_encrypted();
        }
        return 0;
    }

    case WM_TYST_NEW_PEER: {
        if (pending_peer_key.empty()) return 0;

        std::string key = pending_peer_key;

        std::wstring prompt = new_peer_prompt(key);

        // Cancel is the default so a stray Enter or Space can't accept a key
        int answer = MessageBoxW(hwnd, prompt.c_str(), L"Tyst - new contact",
            MB_OKCANCEL | MB_DEFBUTTON2 | MB_ICONWARNING | MB_TOPMOST);

        pending_peer_key.clear();

        if (answer == IDOK) {
            known_peers[key] = PeerInfo{ key, L"" };
            pq_adopt_card(key);
            save_peers();
            set_active_peer(key);
        }

        return 0;
    }

    case WM_CLIPBOARDUPDATE: {
        // before the enabled check, or the flag would stay set and skip a later copy
        if (internal_change) {
            internal_change = false;
            return 0;
        }

        // changes made while sending with Enter
        if (enter_sending || GetClipboardSequenceNumber() <= own_clipboard_change) return 0;

        if (!g_enabled) return 0;

        std::wstring wtext = get_clipboard_text();
        std::string text = wstring_to_utf8(wtext);

        if (text.empty()) return 0;

        last_clipboard_text = text;

        // Strict mode split
        if (text.find(PREFIX) != std::string::npos) {

            overlay_segments = build_segments(text);

            std::string replaced = rebuild_text(overlay_segments);

            if (replaced != text) {
                show_overlay();

                internal_change = true;
                set_clipboard_text(utf8_to_wstring(replaced));
            }
        }
        else {
            std::string encrypted = process_copied_text(text, GetForegroundWindow());
            if (encrypted.empty()) return 0;

            internal_change = true;
            set_clipboard_text(utf8_to_wstring(encrypted));
        }

        return 0;
    }



    }

    return DefWindowProc(hwnd, uMsg, wParam, lParam);
}

#pragma endregion

#pragma region overlay_proc

// Overlay proc

LRESULT CALLBACK OverlayProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);

        HBRUSH bg = CreateSolidBrush(RGB(20, 20, 22));
        FillRect(hdc, &ps.rcPaint, bg);
        DeleteObject(bg);

        SetBkMode(hdc, TRANSPARENT);

        layout_overlay(hdc, true);

        EndPaint(hwnd, &ps);
        return 0;
    }

    // don't take focus away from the app being used
    case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;

    case WM_LBUTTONDOWN:
    case WM_HOTKEY:
        hide_overlay();
        return 0;
    }

    return DefWindowProc(hwnd, msg, wParam, lParam);
}

#pragma endregion


#pragma region entry_point
// Entry point

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow) {
    if (sodium_init() < 0) return 1;
	// crypto_box_keypair(MY_PUBLIC_KEY, MY_SECRET_KEY); -- If you want new identity on each launch..

	// persistent identity
    if (!load_identity()) {
        crypto_box_keypair(MY_PUBLIC_KEY, MY_SECRET_KEY);
        save_identity();
    }

    // quantum-safe part, if this Windows has it
    load_pq();
    if (pq_init() && pq_seed_is_new) save_pq();

    instance_id = get_fingerprint();

    const wchar_t CLASS_NAME[] = L"TystWindow";

    // register window class
    WNDCLASS wc = {};

    wc.hIcon = (HICON)LoadImage(
        hInstance,
        MAKEINTRESOURCE(IDI_ICON1),
        IMAGE_ICON,
        256, 256,
        LR_DEFAULTCOLOR
    );

    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;

    RegisterClass(&wc);

    // create window
    HWND hwnd = CreateWindowEx(
        0,
        CLASS_NAME,
        L"Tyst",
        WS_POPUP | WS_VISIBLE,
        100, 100, 260, WINDOW_HEIGHT,
        nullptr, nullptr, hInstance, nullptr
    );

    INITCOMMONCONTROLSEX icex{};
    icex.dwSize = sizeof(icex);
    icex.dwICC = ICC_WIN95_CLASSES;

    InitCommonControlsEx(&icex);

    tooltip_hwnd = CreateWindowEx(
        WS_EX_TOPMOST,
        TOOLTIPS_CLASS,
        NULL,
        WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT,
        CW_USEDEFAULT, CW_USEDEFAULT,
        hwnd,
        NULL,
        hInstance,
        NULL
    );

    SetWindowPos(tooltip_hwnd, HWND_TOPMOST, 0, 0, 0, 0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);

    TOOLINFO ti = {};
    ti.cbSize = sizeof(TOOLINFO);
    ti.uFlags = TTF_SUBCLASS;
    ti.hwnd = hwnd;
    ti.uId = 1;
    ti.lpszText = (LPWSTR)L"";

    GetClientRect(hwnd, &ti.rect);

    SendMessage(tooltip_hwnd, TTM_ADDTOOL, 0, (LPARAM)&ti);


    load_peers();

    save_peers();

    load_settings();

    HICON hIcon = (HICON)LoadImage(
        hInstance,
        MAKEINTRESOURCE(IDI_ICON1),
        IMAGE_ICON,
        256, 256,
        LR_DEFAULTCOLOR
    );

    SendMessage(hwnd, WM_SETICON, ICON_BIG, (LPARAM)hIcon);
    SendMessage(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hIcon);

    main_hwnd = hwnd;

    // rounded window shape
    HRGN region = CreateRoundRectRgn(0, 0, 260, WINDOW_HEIGHT, 20, 20);
    SetWindowRgn(hwnd, region, TRUE);

    ShowWindow(hwnd, nCmdShow);

    const wchar_t OVERLAY_CLASS[] = L"TystOverlay";

    WNDCLASS owc = {};
    owc.lpfnWndProc = OverlayProc;
    owc.hInstance = hInstance;
    owc.lpszClassName = OVERLAY_CLASS;
    owc.hCursor = LoadCursor(nullptr, IDC_HAND);

    RegisterClass(&owc);

    overlay_hwnd = CreateWindowEx(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        OVERLAY_CLASS,
        L"",
        WS_POPUP,
        0, 0, 200, 50,
        nullptr, nullptr, hInstance, nullptr
    );

	AddClipboardFormatListener(hwnd);

    WNDCLASS lwc = {};
    lwc.style = CS_DBLCLKS;
    lwc.lpfnWndProc = LabelProc;
    lwc.hInstance = hInstance;
    lwc.lpszClassName = LABEL_CLASS;

    RegisterClass(&lwc);

    // idle until screen mode is switched on
    screen_wake = CreateEvent(nullptr, FALSE, FALSE, nullptr);
    screen_thread_running = true;
    std::thread screen_thread(screen_thread_main);

    MSG msg;

    // Loop.
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);

        // while labels glide, move them once per screen frame
        while (labels_gliding && !PeekMessage(&msg, nullptr, 0, 0, PM_NOREMOVE)) {
            DwmFlush();
            step_label_glide();
        }
    }

    screen_thread_running = false;
    SetEvent(screen_wake);
    screen_thread.join();
    if (enter_thread.joinable()) enter_thread.join();

    return 0;
}

#pragma endregion