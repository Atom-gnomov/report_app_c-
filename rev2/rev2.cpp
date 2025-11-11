// rev_fast_mime_gui_autorun.cpp — быстрый системный репорт → email (text + JSON-вложение),
// без консольного окна и с автозапуском (HKCU\...\Run).
//
// Требуется: sealed_secrets.h с DPAPI-блобами EMAIL_BLOB, PASS_BLOB, ENTROPY (+ *_LEN).
// Библиотеки линковки: libcurl, Ws2_32, Iphlpapi, Crypt32, Advapi32.
// Сборка: cl /std:c++17 /EHsc /O2 rev_fast_mime_gui_autorun.cpp /link /SUBSYSTEM:WINDOWS libcurl.lib Ws2_32.lib Iphlpapi.lib Crypt32.lib Advapi32.lib

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN


// Winsock2 ДО windows.h
#include <winsock2.h>
#include <ws2tcpip.h>

#include <windows.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <lmcons.h>     // UNLEN для GetUserNameW
#include <curl/curl.h>
#define CURL_STATICLIB
#include <cstdint>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <cstring>

#include "sealed_secrets.h"

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(linker, "/SUBSYSTEM:WINDOWS") // без консольного окна

// ---------- Мини-лог (тихий режим): %TEMP%\fast_mail.log ----------
static void append_log(const char* msg) {
    wchar_t tpath[MAX_PATH]; DWORD n = GetTempPathW(MAX_PATH, tpath);
    if (n == 0 || n > MAX_PATH) return;
    std::wstring path = std::wstring(tpath) + L"fast_mail.log";
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0; WriteFile(h, msg, (DWORD)strlen(msg), &written, nullptr);
    WriteFile(h, "\r\n", 2, &written, nullptr); CloseHandle(h);
}

static void secure_wipe_string(std::string& s) { if (!s.empty()) SecureZeroMemory(&s[0], s.size()); }

static std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0'); WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), out.data(), n, nullptr, nullptr);
    return out;
}
static std::wstring quote_path(const std::wstring& p) {
    if (!p.empty() && p.front() == L'\"' && p.back() == L'\"') return p;
    return L"\"" + p + L"\"";
}
static std::string json_escape(const std::string& in) {
    std::ostringstream o;
    for (unsigned char c : in) {
        switch (c) {
        case '\"': o << "\\\""; break; case '\\': o << "\\\\"; break;
        case '\b': o << "\\b";  break; case '\f': o << "\\f";  break;
        case '\n': o << "\\n";  break; case '\r': o << "\\r";  break;
        case '\t': o << "\\t";  break;
        default: if (c < 0x20) { o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)c << std::dec; }
               else o << c;
        }
    }
    return o.str();
}
struct Json {
    std::ostringstream ss; bool first = true;
    void begin_obj() { ss << "{"; first = true; } void end_obj() { ss << "}"; }
    void begin_arr() { ss << "["; first = true; } void end_arr() { ss << "]"; }
    void comma() { if (!first) ss << ","; first = false; }
    void kv_str(const std::string& k, const std::string& v) { comma(); ss << "\"" << json_escape(k) << "\":\"" << json_escape(v) << "\""; }
    void kv_num(const std::string& k, long long v) { comma(); ss << "\"" << json_escape(k) << "\":" << v; }
    void kv_bool(const std::string& k, bool v) { comma(); ss << "\"" << json_escape(k) << "\":" << (v ? "true" : "false"); }
    void key(const std::string& k) { comma(); ss << "\"" << json_escape(k) << "\":"; first = true; }
    std::string str() const { return ss.str(); }
};

// ---------- Base64 c переносами 76 кол. (RFC 2045) ----------
static std::string base64_encode(const uint8_t* data, size_t len) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out; out.reserve(((len + 2) / 3) * 4 + (len / 57) * 2);
    size_t i = 0; int col = 0;
    auto put = [&](char c) { out.push_back(c); if (++col == 76) { out.append("\r\n"); col = 0; } };
    while (i + 2 < len) {
        uint32_t v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        put(T[(v >> 18) & 0x3F]); put(T[(v >> 12) & 0x3F]); put(T[(v >> 6) & 0x3F]); put(T[v & 0x3F]); i += 3;
    }
    if (i < len) {
        uint32_t v = data[i] << 16; bool two = (i + 1 < len); if (two) v |= (data[i + 1] << 8);
        put(T[(v >> 18) & 0x3F]); put(T[(v >> 12) & 0x3F]); if (two) { put(T[(v >> 6) & 0x3F]); put('='); }
        else { put('='); put('='); }
    }
    if (col) out.append("\r\n"); return out;
}

// ---------- DPAPI ----------
static bool dpapi_unprotect(const unsigned char* blob, unsigned int blob_len,
    const unsigned char* ent, unsigned int ent_len,
    std::string& out) {
    DATA_BLOB in{ (DWORD)blob_len, const_cast<BYTE*>(blob) };
    DATA_BLOB entropy{ (DWORD)ent_len, const_cast<BYTE*>(ent) };
    DATA_BLOB plain{};
    if (!CryptUnprotectData(&in, nullptr, ent_len ? &entropy : nullptr, nullptr, nullptr,
        CRYPTPROTECT_UI_FORBIDDEN, &plain)) return false;
    out.assign(reinterpret_cast<char*>(plain.pbData),
        reinterpret_cast<char*>(plain.pbData) + plain.cbData);
    LocalFree(plain.pbData); return true;
}

// ---------- Быстрые сборщики ----------
static bool reg_read_string(HKEY root, const std::wstring& sub, const std::wstring& val, std::wstring& out) {
    HKEY h = nullptr; if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return false;
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(h, val.c_str(), 0, &type, nullptr, &size) != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) { RegCloseKey(h); return false; }
    std::wstring buf(size / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(h, val.c_str(), 0, &type, (LPBYTE)buf.data(), &size) == ERROR_SUCCESS) { if (!buf.empty() && buf.back() == L'\0') buf.pop_back(); out = buf; RegCloseKey(h); return true; }
    RegCloseKey(h); return false;
}
static void collect_host(Json& j) {
    wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1]{}; DWORD csz = MAX_COMPUTERNAME_LENGTH + 1;
    std::string cn = GetComputerNameExW(ComputerNamePhysicalDnsHostname, comp, &csz) ? wide_to_utf8(comp) : "unknown";
    wchar_t user[UNLEN + 1]{}; DWORD usz = UNLEN + 1;
    std::string un = GetUserNameW(user, &usz) ? wide_to_utf8(user) : "unknown";
    j.key("host"); j.begin_obj(); j.kv_str("computer_name", cn); j.kv_str("user_name", un); j.end_obj();
}
static std::string cpu_arch_name(WORD a) { switch (a) { case PROCESSOR_ARCHITECTURE_AMD64:return "x64"; case PROCESSOR_ARCHITECTURE_INTEL:return "x86"; case PROCESSOR_ARCHITECTURE_ARM64:return "ARM64"; default:return "unknown"; } }
                                                                                         static void collect_cpu(Json& j) {
                                                                                             SYSTEM_INFO si{}; GetNativeSystemInfo(&si); DWORD logical = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
                                                                                             j.key("cpu"); j.begin_obj(); j.kv_str("arch", cpu_arch_name(si.wProcessorArchitecture)); j.kv_num("logical_processors", (long long)logical); j.end_obj();
                                                                                         }
                                                                                         static void collect_memory(Json& j) {
                                                                                             MEMORYSTATUSEX ms{ sizeof(ms) }; j.key("memory"); j.begin_obj();
                                                                                             if (GlobalMemoryStatusEx(&ms)) { j.kv_num("total_bytes", (long long)ms.ullTotalPhys); j.kv_num("avail_bytes", (long long)ms.ullAvailPhys); } j.end_obj();
                                                                                         }
                                                                                         static void collect_os(Json& j) {
                                                                                             std::wstring base = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
                                                                                             std::wstring product, display, releaseId, build;
                                                                                             reg_read_string(HKEY_LOCAL_MACHINE, base, L"ProductName", product);
                                                                                             reg_read_string(HKEY_LOCAL_MACHINE, base, L"DisplayVersion", display);
                                                                                             reg_read_string(HKEY_LOCAL_MACHINE, base, L"ReleaseId", releaseId);
                                                                                             reg_read_string(HKEY_LOCAL_MACHINE, base, L"CurrentBuildNumber", build);
                                                                                             j.key("os"); j.begin_obj();
                                                                                             if (!product.empty()) j.kv_str("product_name", wide_to_utf8(product));
                                                                                             if (!display.empty()) j.kv_str("display_version", wide_to_utf8(display));
                                                                                             else if (!releaseId.empty()) j.kv_str("display_version", wide_to_utf8(releaseId));
                                                                                             if (!build.empty())   j.kv_str("build", wide_to_utf8(build));
                                                                                             j.end_obj();
                                                                                         }
                                                                                         static void collect_system_drive(Json& j) {
                                                                                             wchar_t winDir[MAX_PATH]; GetWindowsDirectoryW(winDir, MAX_PATH); std::wstring wd(winDir);
                                                                                             std::wstring root = (wd.size() >= 3 && wd[1] == L':' && (wd[2] == L'\\' || wd[2] == L'/')) ? wd.substr(0, 3) : L"C:\\";
                                                                                             ULARGE_INTEGER total{}, freeTotal{}; GetDiskFreeSpaceExW(root.c_str(), nullptr, &total, &freeTotal);
                                                                                             j.key("system_drive"); j.begin_obj(); j.kv_str("root", wide_to_utf8(root)); j.kv_num("total_bytes", (long long)total.QuadPart); j.kv_num("free_bytes", (long long)freeTotal.QuadPart); j.end_obj();
                                                                                         }
                                                                                         static std::string mac_to_str(const BYTE* p, ULONG len) { std::ostringstream s; for (ULONG i = 0;i < len;i++) { if (i) s << ":"; s << std::hex << std::setw(2) << std::setfill('0') << (unsigned)p[i]; } return s.str(); }
                                                                                         static void sockaddr_to_string_utf8(const SOCKADDR* sa, DWORD salen, std::string& out) {
                                                                                             wchar_t wbuf[128]; DWORD wlen = (DWORD)(sizeof(wbuf) / sizeof(wbuf[0]));
                                                                                             if (WSAAddressToStringW((LPSOCKADDR)sa, salen, nullptr, wbuf, &wlen) == 0) { out = wide_to_utf8(std::wstring(wbuf)); }
                                                                                         }
                                                                                         static void collect_network(Json& j) {
                                                                                             j.key("network"); j.begin_arr();
                                                                                             ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_PREFIX;
                                                                                             ULONG family = AF_UNSPEC; ULONG size = 0;
                                                                                             if (GetAdaptersAddresses(family, flags, nullptr, nullptr, &size) == ERROR_BUFFER_OVERFLOW) {
                                                                                                 std::vector<unsigned char> buf(size); auto* aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
                                                                                                 if (GetAdaptersAddresses(family, flags, nullptr, aa, &size) == NO_ERROR) {
                                                                                                     for (auto* p = aa; p; p = p->Next) {
                                                                                                         if (p->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
                                                                                                         if (p->OperStatus != IfOperStatusUp) continue;
                                                                                                         Json a; a.begin_obj(); a.kv_str("name", wide_to_utf8(p->FriendlyName ? p->FriendlyName : L""));
                                                                                                         a.kv_str("mac", mac_to_str(p->PhysicalAddress, p->PhysicalAddressLength));
                                                                                                         a.key("ip"); a.begin_arr(); int c = 0; for (auto* u = p->FirstUnicastAddress; u && c < 4; u = u->Next, ++c) {
                                                                                                             std::string ip; sockaddr_to_string_utf8(u->Address.lpSockaddr, u->Address.iSockaddrLength, ip);
                                                                                                             a.comma(); a.ss << "\"" << json_escape(ip) << "\"";
                                                                                                         } a.end_arr(); a.end_obj(); j.comma(); j.ss << a.str();
                                                                                                     }
                                                                                                 }
                                                                                             }
                                                                                             j.end_arr();
                                                                                         }
                                                                                         static std::string iso_utc_now() {
                                                                                             SYSTEMTIME st{}; GetSystemTime(&st); std::ostringstream iso;
                                                                                             iso << std::setfill('0') << st.wYear << "-" << std::setw(2) << st.wMonth << "-" << std::setw(2) << st.wDay << "T" << std::setw(2) << st.wHour << ":" << std::setw(2) << st.wMinute << ":" << std::setw(2) << st.wSecond << "Z"; return iso.str();
                                                                                         }
                                                                                         static std::string rfc2822_date_gmt() {
                                                                                             std::time_t now = std::time(nullptr); std::tm gm{}; gmtime_s(&gm, &now);
                                                                                             char buf[64]{}; std::strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S +0000", &gm); return buf;
                                                                                         }
                                                                                         static void collect_power_uptime_timezone(Json& j) {
                                                                                             SYSTEM_POWER_STATUS sps{}; j.key("power"); j.begin_obj();
                                                                                             if (GetSystemPowerStatus(&sps)) { j.kv_num("ac_line_status", (long long)sps.ACLineStatus); j.kv_num("battery_percent", (long long)sps.BatteryLifePercent); }
                                                                                             j.end_obj(); j.kv_num("uptime_ms", (long long)GetTickCount64());
                                                                                             TIME_ZONE_INFORMATION tzi{}; DWORD r = GetTimeZoneInformation(&tzi);
                                                                                             j.key("time_zone"); j.begin_obj(); j.kv_str("standard_name", wide_to_utf8(tzi.StandardName)); j.kv_str("daylight_name", wide_to_utf8(tzi.DaylightName));
                                                                                             j.kv_num("bias_minutes", (long long)tzi.Bias); j.kv_num("mode", (long long)r); j.end_obj();
                                                                                         }
                                                                                         static std::string build_snapshot_json() {
                                                                                             Json j; j.begin_obj(); j.kv_str("schema", "fast_system_info/v1"); j.kv_str("collected_utc", iso_utc_now());
                                                                                             collect_host(j); collect_os(j); collect_cpu(j); collect_memory(j); collect_system_drive(j); collect_network(j); collect_power_uptime_timezone(j); j.end_obj(); return j.str();
                                                                                         }

                                                                                         // ---------- Автозапуск: HKCU\Software\Microsoft\Windows\CurrentVersion\Run ----------
                                                                                         static bool ensure_autorun_current_user(const wchar_t* appName) {
     
                                                                                             wchar_t pathW[MAX_PATH]; DWORD n = GetModuleFileNameW(nullptr, pathW, MAX_PATH);
                                                                                             if (n == 0 || n >= MAX_PATH) { append_log("GetModuleFileNameW failed"); return false; }

                                                                                             std::wstring quoted = quote_path(pathW); // "C:\path\app.exe"
                                                                                             HKEY hKey = nullptr;
                                                                                             LONG r = RegCreateKeyExW(HKEY_CURRENT_USER,
                                                                                                 L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                                                                                 0, nullptr, 0, KEY_READ | KEY_SET_VALUE, nullptr, &hKey, nullptr);
                                                                                             if (r != ERROR_SUCCESS) { append_log("RegCreateKeyExW HKCU Run failed"); return false; }

                                                                                             // Проверим, совпадает ли уже установленное значение
                                                                                             wchar_t exist[1024]; DWORD type = REG_SZ, cb = sizeof(exist);
                                                                                             bool needSet = true;
                                                                                             if (RegGetValueW(hKey, nullptr, appName, RRF_RT_REG_SZ, &type, exist, &cb) == ERROR_SUCCESS) {
                                                                                                 if (quoted == exist) needSet = false;
                                                                                             }
                                                                                             bool ok = true;
                                                                                             if (needSet) {
                                                                                                 DWORD bytes = (DWORD)((quoted.size() + 1) * sizeof(wchar_t));
                                                                                                 if (RegSetValueExW(hKey, appName, 0, REG_SZ, (const BYTE*)quoted.c_str(), bytes) != ERROR_SUCCESS) {
                                                                                                     append_log("RegSetValueExW failed"); ok = false;
                                                                                                 }
                                                                                             }
                                                                                             RegCloseKey(hKey);
                                                                                             return ok;
                                                                                         }

                                                                                         // ---------- Email payload callback для libcurl ----------
                                                                                         static size_t payload_cb(char* ptr, size_t sz, size_t nm, void* userdata) {
                                                                                             auto* msg = static_cast<std::string*>(userdata);
                                                                                             const size_t want = sz * nm; if (msg->empty()) return 0;
                                                                                             const size_t n = (msg->size() < want) ? msg->size() : want; memcpy(ptr, msg->data(), n); msg->erase(0, n); return n;
                                                                                         }

                                                                                         // ---------- Точка входа (Windows subsystem, без консоли) ----------
                                                                                         int APIENTRY wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
                                                                                             // 1) Winsock
                                                                                             WSADATA wsa{}; if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { append_log("WSAStartup failed"); return 10; }

                                                                                             // 2) Автозапуск (HKCU)
                                                                                             if (!ensure_autorun_current_user(L"FastSystemReporter")) {
                                                                                                 append_log("ensure_autorun_current_user failed");
                                                                                                 // продолжаем работу, автозапуск не критичен для отправки письма
                                                                                             }

                                                                                             // 3) Расшифровка учётных данных
                                                                                             std::string email, password;
                                                                                             if (!dpapi_unprotect(EMAIL_BLOB, EMAIL_BLOB_LEN, ENTROPY, ENTROPY_LEN, email)) { append_log("Decrypt email failed"); WSACleanup(); return 1; }
                                                                                             if (!dpapi_unprotect(PASS_BLOB, PASS_BLOB_LEN, ENTROPY, ENTROPY_LEN, password)) { append_log("Decrypt password failed"); WSACleanup(); return 2; }

                                                                                             // 4) JSON + base64 для вложения
                                                                                             std::string json = build_snapshot_json();
                                                                                             std::string json_b64 = base64_encode(reinterpret_cast<const uint8_t*>(json.data()), json.size());

                                                                                             // 5) Тема/Host
                                                                                             wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1]{}; DWORD csz = MAX_COMPUTERNAME_LENGTH + 1;
                                                                                             std::string host = GetComputerNameExW(ComputerNamePhysicalDnsHostname, comp, &csz) ? wide_to_utf8(comp) : "host";
                                                                                             std::ostringstream subj; subj << "Fast system snapshot (" << host << ")";

                                                                                             // 6) MIME сообщение (text + вложение JSON)
                                                                                             const char* B = "====BOUNDARY_FAST_SNAPSHOT_6f1d6b9e====";
                                                                                             std::ostringstream oss;
                                                                                             oss << "Date: " << rfc2822_date_gmt() << "\r\n";
                                                                                             oss << "To: " << email << "\r\n";
                                                                                             oss << "From: " << email << "\r\n";
                                                                                             oss << "Subject: " << subj.str() << "\r\n";
                                                                                             oss << "MIME-Version: 1.0\r\n";
                                                                                             oss << "Content-Type: multipart/mixed; boundary=\"" << B << "\"\r\n\r\n";
                                                                                             // text/plain
                                                                                             oss << "--" << B << "\r\n";
                                                                                             oss << "Content-Type: text/plain; charset=utf-8\r\n";
                                                                                             oss << "Content-Transfer-Encoding: 8bit\r\n\r\n";
                                                                                             oss << "Fast system snapshot is attached as fast_system_info.json.\r\n";
                                                                                             oss << "Host: " << host << "\r\n";
                                                                                             oss << "UTC:  " << iso_utc_now() << "\r\n\r\n";
                                                                                             // attachment
                                                                                             oss << "--" << B << "\r\n";
                                                                                             oss << "Content-Type: application/json; name=\"fast_system_info.json\"\r\n";
                                                                                             oss << "Content-Transfer-Encoding: base64\r\n";
                                                                                             oss << "Content-Disposition: attachment; filename=\"fast_system_info.json\"\r\n\r\n";
                                                                                             oss << json_b64; if (json_b64.empty() || json_b64.back() != '\n') oss << "\r\n";
                                                                                             oss << "--" << B << "--\r\n";
                                                                                             std::string message = oss.str();

                                                                                             // 7) Отправка SMTPS через ukr.net
                                                                                             curl_global_init(CURL_GLOBAL_DEFAULT);
                                                                                             CURL* curl = curl_easy_init();
                                                                                             if (!curl) { append_log("curl init failed"); curl_global_cleanup(); secure_wipe_string(password); WSACleanup(); return 3; }

                                                                                             struct curl_slist* rcpt = nullptr; rcpt = curl_slist_append(rcpt, email.c_str());
                                                                                             curl_easy_setopt(curl, CURLOPT_URL, "smtps://smtp.ukr.net:465");
                                                                                             curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)CURLPROTO_SMTPS);
                                                                                             curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, (long)CURLPROTO_SMTPS);
                                                                                             curl_easy_setopt(curl, CURLOPT_USERNAME, email.c_str());
                                                                                             curl_easy_setopt(curl, CURLOPT_PASSWORD, password.c_str());
                                                                                             curl_easy_setopt(curl, CURLOPT_MAIL_FROM, email.c_str());
                                                                                             curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpt);
                                                                                             curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
                                                                                             curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
                                                                                             curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
                                                                                             curl_easy_setopt(curl, CURLOPT_READFUNCTION, payload_cb);
                                                                                             curl_easy_setopt(curl, CURLOPT_READDATA, &message);
                                                                                             curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);

                                                                                             CURLcode res = curl_easy_perform(curl);
                                                                                             if (res != CURLE_OK) { append_log(curl_easy_strerror(res)); curl_slist_free_all(rcpt); curl_easy_cleanup(curl); curl_global_cleanup(); secure_wipe_string(password); WSACleanup(); return 4; }

                                                                                             curl_slist_free_all(rcpt); curl_easy_cleanup(curl); curl_global_cleanup();
                                                                                             secure_wipe_string(password); WSACleanup(); return 0;
                                                                                         }
