// native-mirror-installer — the Windows extension (CONTRACT.md, sections 2 and 3).
//
// Installs what a site's server signs for into a per-user folder, %LOCALAPPDATA%\<app.json id>\apps\<product>,
// never asking for admin; marks executables with the Mark of the Web so SmartScreen still checks them; opens and
// removes them; and updates the shell itself. The page sends only a ticket or a product id: everything that
// matters comes from a descriptor this code redeemed and checked (installer_core.h), and every install,
// uninstall and launch is confirmed in a task dialog showing the descriptor's own name and publisher.
//
// WinHTTP for the network (redirects off), BCrypt for SHA-256, comctl32's TaskDialog for the questions.

#include "installer_core.h"
#include "mirror_extension.h"

#include <bcrypt.h>
#include <commctrl.h>
#include <shellapi.h>
#include <winhttp.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <thread>

namespace {

using mirror::json::Value;
namespace error = mirror::error;

constexpr wchar_t kUserAgent[] = L"native-mirror-installer/0.1.0 (windows)";
constexpr int64_t kDaySeconds = 24 * 60 * 60;
constexpr size_t kMaxJsonBytes = 8 * 1024 * 1024;

// --- configuration (app.json "installer") -----------------------------------------------------------------

struct Config {
  std::string api;
  std::string keys;
  std::set<std::string> download_hosts;
  std::string self_app;
};
Config g_config;

std::string Lower(std::string s) {
  for (char& c : s) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
  return s;
}

int64_t Now() { return static_cast<int64_t>(std::time(nullptr)); }

// --- why a job stopped ------------------------------------------------------------------------------------

struct Stop {
  const char* code;
  std::string message;
};

// --- URLs and WinHTTP -------------------------------------------------------------------------------------

struct Url {
  bool https = false;
  std::wstring host;
  INTERNET_PORT port = 0;
  std::wstring path;  // with the query
  std::string host_utf8;
  std::string without_query;
};

// An http(s) URL with a host and no user info; http only in a dev build.
bool ParseUrl(const std::string& text, Url* out) {
  const std::wstring wide = mirror::Wide(text);
  URL_COMPONENTS parts = {sizeof parts};
  parts.dwSchemeLength = parts.dwHostNameLength = parts.dwUrlPathLength = parts.dwExtraInfoLength =
      parts.dwUserNameLength = parts.dwPasswordLength = static_cast<DWORD>(-1);
  if (wide.empty() || !WinHttpCrackUrl(wide.c_str(), static_cast<DWORD>(wide.size()), 0, &parts)) return false;
  if (parts.dwUserNameLength || parts.dwPasswordLength || !parts.dwHostNameLength) return false;
  if (parts.nScheme == INTERNET_SCHEME_HTTPS) {
    out->https = true;
  } else if (parts.nScheme == INTERNET_SCHEME_HTTP && mirror::DevBuild()) {
    out->https = false;
  } else {
    return false;
  }
  out->host.assign(parts.lpszHostName, parts.dwHostNameLength);
  out->port = parts.nPort;
  out->path.assign(parts.lpszUrlPath, parts.dwUrlPathLength);
  if (parts.dwExtraInfoLength) out->path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
  if (out->path.empty()) out->path = L"/";
  out->host_utf8 = Lower(mirror::Utf8(out->host));
  const std::wstring before_query(wide.c_str(), parts.lpszUrlPath + parts.dwUrlPathLength - wide.c_str());
  out->without_query = mirror::Utf8(before_query);
  return true;
}

// One request handle that another thread may close to cancel what it is doing.
class Cancellable {
 public:
  void Set(HINTERNET handle) {
    std::lock_guard<std::mutex> lock(mutex_);
    handle_ = handle;
  }
  // The worker, when done with the handle.
  void Release() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (handle_) WinHttpCloseHandle(handle_);
    handle_ = nullptr;
  }
  // Another thread: aborts the call in progress.
  void Abort() { Release(); }

 private:
  std::mutex mutex_;
  HINTERNET handle_ = nullptr;
};

class Http {
 public:
  Http() {
    session_ = WinHttpOpen(kUserAgent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                           WINHTTP_NO_PROXY_BYPASS, 0);
    if (session_) WinHttpSetTimeouts(session_, 15000, 15000, 30000, 30000);
  }
  ~Http() {
    if (connection_) WinHttpCloseHandle(connection_);
    if (session_) WinHttpCloseHandle(session_);
  }
  Http(const Http&) = delete;
  Http& operator=(const Http&) = delete;

  // Sends the request and reads the status. `request` holds the handle until the caller releases it.
  int Open(const Url& url, const wchar_t* method, const std::string& body, Cancellable* request) {
    if (!session_) return -1;
    if (connection_) WinHttpCloseHandle(connection_);
    connection_ = WinHttpConnect(session_, url.host.c_str(), url.port, 0);
    if (!connection_) return -1;
    HINTERNET handle = WinHttpOpenRequest(connection_, method, url.path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, url.https ? WINHTTP_FLAG_SECURE : 0);
    if (!handle) return -1;
    request->Set(handle);
    DWORD no_redirects = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(handle, WINHTTP_OPTION_DISABLE_FEATURE, &no_redirects, sizeof no_redirects);
    const wchar_t* headers = body.empty() ? L"Accept: application/json\r\n"
                                          : L"Accept: application/json\r\nContent-Type: application/json\r\n";
    if (!WinHttpSendRequest(handle, headers, static_cast<DWORD>(-1L), const_cast<char*>(body.data()),
                            static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0) ||
        !WinHttpReceiveResponse(handle, nullptr))
      return -1;
    DWORD status = 0;
    DWORD size = sizeof status;
    if (!WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                             &status, &size, WINHTTP_NO_HEADER_INDEX))
      return -1;
    handle_ = handle;
    return static_cast<int>(status);
  }

  // The Content-Length the server declared, or -1.
  int64_t Length() const {
    wchar_t text[32];
    DWORD size = sizeof text;
    if (!WinHttpQueryHeaders(handle_, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX, text, &size,
                             WINHTTP_NO_HEADER_INDEX))
      return -1;
    return _wtoi64(text);
  }

  // Reads up to `capacity` bytes; 0 at the end, -1 on failure.
  int64_t Read(void* buffer, DWORD capacity) {
    DWORD read = 0;
    if (!WinHttpReadData(handle_, buffer, capacity, &read)) return -1;
    return read;
  }

 private:
  HINTERNET session_ = nullptr;
  HINTERNET connection_ = nullptr;
  HINTERNET handle_ = nullptr;
};

// The server's own words for an error ("message" or "error"), or the status.
std::string ServerMessage(int status, const std::string& body) {
  Value answer;
  if (mirror::json::Parse(body, &answer) && answer.IsObject()) {
    for (const char* key : {"message", "error"}) {
      std::string words = answer.String(key);
      if (!words.empty()) return "server " + std::to_string(status) + ": " + words.substr(0, 200);
    }
  }
  return "server " + std::to_string(status);
}

// GET or POST a JSON object; a 404 is the ticket's own message.
Value Exchange(const std::string& url_text, const wchar_t* method, const std::string& body, Cancellable* request) {
  Url url;
  if (!ParseUrl(url_text, &url)) throw Stop{error::kFailed, "the installer's api URL is not allowed"};
  Http http;
  const int status = http.Open(url, method, body, request);
  std::string text;
  if (status > 0) {
    char buffer[16 * 1024];
    int64_t read;
    while ((read = http.Read(buffer, sizeof buffer)) > 0) {
      text.append(buffer, static_cast<size_t>(read));
      if (text.size() > kMaxJsonBytes) break;
    }
  }
  request->Release();
  if (status <= 0) throw Stop{error::kFailed, "network: the server did not answer"};
  if (status == 404) throw Stop{error::kFailed, "the ticket was used, expired or is unknown"};
  if (status != 200) throw Stop{error::kFailed, ServerMessage(status, text)};
  Value answer;
  if (text.size() > kMaxJsonBytes || !mirror::json::Parse(text, &answer) || !answer.IsObject())
    throw Stop{error::kFailed, "the server's answer is not JSON"};
  return answer;
}

// --- files ------------------------------------------------------------------------------------------------

std::wstring AppsFolder() { return mirror::DataDirectory() + L"\\apps"; }

std::wstring Native(const std::string& relative) {
  std::wstring out = mirror::Wide(relative);
  for (wchar_t& c : out)
    if (c == L'/') c = L'\\';
  return out;
}

bool MakeFolders(const std::wstring& path) {
  for (size_t at = path.find(L'\\', 3); at != std::wstring::npos; at = path.find(L'\\', at + 1)) {
    const std::wstring part = path.substr(0, at);
    if (!CreateDirectoryW(part.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
  }
  return CreateDirectoryW(path.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

// Deletes a folder and everything in it; true when it is gone.
bool RemoveTree(const std::wstring& folder) {
  WIN32_FIND_DATAW item;
  HANDLE find = FindFirstFileW((folder + L"\\*").c_str(), &item);
  if (find != INVALID_HANDLE_VALUE) {
    do {
      const std::wstring name = item.cFileName;
      if (name == L"." || name == L"..") continue;
      const std::wstring path = folder + L"\\" + name;
      if ((item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        RemoveTree(path);
      } else {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(path.c_str());
      }
    } while (FindNextFileW(find, &item));
    FindClose(find);
  }
  return RemoveDirectoryW(folder.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND;
}

bool Exists(const std::wstring& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

// Mark of the Web, so SmartScreen and Office still treat the file as downloaded from `url`.
void MarkOfTheWeb(const std::wstring& path, const std::string& url) {
  const std::string text = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=" + url + "\r\n";
  HANDLE stream = CreateFileW((path + L":Zone.Identifier").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  if (stream == INVALID_HANDLE_VALUE) return;
  DWORD written = 0;
  WriteFile(stream, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
  CloseHandle(stream);
}

bool IsExecutable(const std::string& path) {
  static const char* kTypes[] = {".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".msi", ".vbs", ".js"};
  const std::string lower = Lower(path);
  for (const char* type : kTypes) {
    const size_t n = strlen(type);
    if (lower.size() >= n && lower.compare(lower.size() - n, n, type) == 0) return true;
  }
  return false;
}

class Sha256 {
 public:
  Sha256() {
    BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (provider_) BCryptCreateHash(provider_, &hash_, nullptr, 0, nullptr, 0, 0);
  }
  ~Sha256() {
    if (hash_) BCryptDestroyHash(hash_);
    if (provider_) BCryptCloseAlgorithmProvider(provider_, 0);
  }
  void Update(const void* data, size_t length) {
    BCryptHashData(hash_, static_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(length), 0);
  }
  std::string Hex() {
    uint8_t digest[32] = {};
    BCryptFinishHash(hash_, digest, sizeof digest, 0);
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : digest) {
      out += kDigits[b >> 4];
      out += kDigits[b & 0xf];
    }
    return out;
  }

 private:
  BCRYPT_ALG_HANDLE provider_ = nullptr;
  BCRYPT_HASH_HANDLE hash_ = nullptr;
};

// --- the record of what this shell installed, and the last update answer -----------------------------------

std::mutex g_records_mutex;

std::wstring RecordsFile() { return mirror::DataDirectory() + L"\\installer.json"; }

Value ReadRecords() {
  HANDLE file = CreateFileW(RecordsFile().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
  Value out;
  if (file != INVALID_HANDLE_VALUE) {
    std::string text;
    char buffer[8192];
    DWORD read = 0;
    while (ReadFile(file, buffer, sizeof buffer, &read, nullptr) && read) text.append(buffer, read);
    CloseHandle(file);
    mirror::json::Parse(text, &out);
  }
  if (!out.IsObject()) out = Value::Object();
  if (!out.Find("apps") || !out.Find("apps")->IsObject()) out.Set("apps", Value::Object());
  return out;
}

void WriteRecords(const Value& records) {
  MakeFolders(mirror::DataDirectory());
  const std::wstring temp = RecordsFile() + L".new";
  HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return;
  const std::string text = records.Dump();
  DWORD written = 0;
  const bool ok = WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) && written == text.size();
  FlushFileBuffers(file);
  CloseHandle(file);
  if (ok) MoveFileExW(temp.c_str(), RecordsFile().c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
}

// The record of one product, or a null Value.
Value Record(const std::string& app) {
  std::lock_guard<std::mutex> lock(g_records_mutex);
  const Value records = ReadRecords();
  const Value* found = records.Find("apps")->Find(app);
  return found && found->IsObject() ? *found : Value();
}

void PutRecord(const std::string& app, Value record) {
  std::lock_guard<std::mutex> lock(g_records_mutex);
  Value records = ReadRecords();
  Value apps = *records.Find("apps");
  apps.Set(app, std::move(record));
  records.Set("apps", std::move(apps));
  WriteRecords(records);
}

void RemoveRecord(const std::string& app) {
  std::lock_guard<std::mutex> lock(g_records_mutex);
  Value records = ReadRecords();
  Value apps = Value::Object();
  for (const auto& [name, value] : records.Find("apps")->Members())
    if (name != app) apps.Set(name, value);
  records.Set("apps", std::move(apps));
  WriteRecords(records);
}

// What the update question last answered for this very build: {"state", "version", "checked"}.
Value SelfState() {
  std::lock_guard<std::mutex> lock(g_records_mutex);
  const Value records = ReadRecords();
  const Value* self = records.Find("self");
  int64_t build = 0;
  if (self && self->IsObject() && self->Find("build") && self->Find("build")->AsInteger(&build) &&
      build == mirror::Build())
    return *self;
  return Value::Object().Set("state", "ok").Set("version", nullptr).Set("checked", 0);
}

void PutSelfState(const std::string& state, const Value& version) {
  std::lock_guard<std::mutex> lock(g_records_mutex);
  Value records = ReadRecords();
  records.Set("self", Value::Object()
                          .Set("build", mirror::Build())
                          .Set("state", state)
                          .Set("version", version)
                          .Set("checked", Now()));
  WriteRecords(records);
}

std::string SelfStateName() { return SelfState().String("state"); }

}  // namespace

namespace {

// --- native questions -------------------------------------------------------------------------------------

std::wstring WindowTitle() {
  wchar_t title[256] = L"";
  GetWindowTextW(mirror::Window(), title, 256);
  return title;
}

// A task dialog with one action button and Cancel, on the UI thread. `shown` gets its window while it is up, so
// another thread can click Cancel.
bool Ask(const std::wstring& main, const std::wstring& content, const std::wstring& yes,
         std::atomic<HWND>* shown = nullptr) {
  const std::wstring title = WindowTitle();
  TASKDIALOG_BUTTON buttons[] = {{IDOK, yes.c_str()}};
  TASKDIALOGCONFIG config = {sizeof config};
  config.hwndParent = mirror::Window();
  config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
  config.dwCommonButtons = TDCBF_CANCEL_BUTTON;
  config.pszWindowTitle = title.c_str();
  config.pszMainInstruction = main.c_str();
  config.pszContent = content.c_str();
  config.cButtons = 1;
  config.pButtons = buttons;
  config.nDefaultButton = IDOK;
  config.lpCallbackData = reinterpret_cast<LONG_PTR>(shown);
  config.pfCallback = [](HWND window, UINT note, WPARAM, LPARAM, LONG_PTR data) -> HRESULT {
    auto* slot = reinterpret_cast<std::atomic<HWND>*>(data);
    if (slot && note == TDN_CREATED) slot->store(window);
    if (slot && note == TDN_DESTROYED) slot->store(nullptr);
    return S_OK;
  };
  int pressed = IDCANCEL;
  if (FAILED(TaskDialogIndirect(&config, &pressed, nullptr, nullptr))) return false;
  return pressed == IDOK;
}

std::wstring Megabytes(uint64_t bytes) {
  wchar_t text[64];
  swprintf_s(text, L"%.1f MB", static_cast<double>(bytes) / 1e6);
  return text;
}

// --- one install ------------------------------------------------------------------------------------------

std::string NewJobId() {
  uint8_t bytes[8];
  BCryptGenRandom(nullptr, bytes, sizeof bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  static const char kDigits[] = "0123456789abcdef";
  std::string out;
  for (uint8_t b : bytes) {
    out += kDigits[b >> 4];
    out += kDigits[b & 0xf];
  }
  return out;
}

std::string UpdateUrl() {
  return g_config.api + "/delivery/mirror/update?store=" + mirror::Store() +
         "&platform=windows&build=" + std::to_string(mirror::Build());
}

void Restart();

// An install of a redeemed ticket, or (ticket empty) of the shell's own update.
class Job : public std::enable_shared_from_this<Job> {
 public:
  // `confirmed`: the user already said yes natively (the update screen's button).
  Job(std::string ticket, bool confirmed) : id(NewJobId()), ticket_(std::move(ticket)), confirmed_(confirmed) {}

  const std::string id;
  std::atomic<bool> finished{false};
  std::atomic<bool> succeeded{false};
  std::atomic<uint64_t> done_bytes{0}, total_bytes{0};

  bool Self() const { return ticket_.empty(); }

  void Start() {
    std::thread([self = shared_from_this()] { self->Run(); }).detach();
  }

  void Cancel() {
    cancelled_ = true;
    request_.Abort();
    if (HWND dialog = dialog_.load()) PostMessageW(dialog, TDM_CLICK_BUTTON, IDCANCEL, 0);
  }

  std::string Message() {
    std::lock_guard<std::mutex> lock(mutex_);
    return message_;
  }

 private:
  void Run() {
    const char* code = nullptr;
    std::string message;
    try {
      Perform();
    } catch (const Stop& stop) {
      code = stop.code;
      message = stop.message;
    } catch (const std::exception& failure) {
      code = error::kFailed;
      message = std::string("the installer failed: ") + failure.what();
    }
    if (!staging_.empty()) RemoveTree(staging_);
    if (code && cancelled_) {
      code = error::kFailed;
      message = "cancelled";
    }
    {
      std::lock_guard<std::mutex> lock(mutex_);
      message_ = message;
    }
    Value done = Value::Object().Set("job", id).Set("ok", code == nullptr);
    if (code) done.Set("error", Value::Object().Set("code", code).Set("message", message));
    mirror::Emit("install.done", std::move(done));
    succeeded = code == nullptr;
    finished = true;
  }

  void State(const char* state) {
    mirror::Emit("install.state", Value::Object().Set("job", id).Set("state", state));
  }

  void Progress(bool force) {
    const ULONGLONG now = GetTickCount64();
    if (!force && now - last_progress_ < 250) return;
    last_progress_ = now;
    mirror::Emit("install.progress", Value::Object()
                                         .Set("job", id)
                                         .Set("done_bytes", static_cast<int64_t>(done_bytes.load()))
                                         .Set("total_bytes", static_cast<int64_t>(total_bytes.load())));
  }

  void StopIfCancelled() {
    if (cancelled_) throw Stop{error::kFailed, "cancelled"};
  }

  // Runs on the UI thread and waits for the answer here.
  bool AskFromWorker(const std::wstring& main, const std::wstring& content, const std::wstring& yes) {
    auto answer = std::make_shared<std::promise<bool>>();
    std::future<bool> result = answer->get_future();
    mirror::Post([self = shared_from_this(), answer, main, content, yes] {
      answer->set_value(!self->cancelled_ && Ask(main, content, yes, &self->dialog_));
    });
    // A window already gone never runs the task: a minute of nothing is a no.
    if (result.wait_for(std::chrono::minutes(10)) != std::future_status::ready) return false;
    return result.get();
  }

  void Perform() {
    // 1. The descriptor, redeemed (or the update answer's) and checked.
    Value redeemed;
    if (Self()) {
      const Value answer = Exchange(UpdateUrl(), L"GET", std::string(), &request_);
      const Value* found = answer.Find("redeem");
      if (!found || !found->IsObject()) throw Stop{error::kFailed, "no update to install"};
      redeemed = *found;
    } else {
      const Value body = Value::Object().Set("ticket", ticket_).Set("platform", "windows").Set("abis", mirror::Abis());
      redeemed = Exchange(g_config.api + "/delivery/tickets/redeem", L"POST", body.Dump(), &request_);
    }
    installer::Descriptor d;
    std::string why;
    const std::string text = redeemed.String("descriptor");
    if (!installer::VerifySignature(text, redeemed.String("kid"), redeemed.String("signature"), g_config.keys, &why) ||
        !installer::ParseDescriptor(text, "windows", Now(), &d, &why))
      throw Stop{error::kFailed, "the descriptor is refused: " + why};
    if (Self() ? d.app != g_config.self_app || d.kind != "exe"
               : d.ticket_id != installer::TicketId(ticket_) || d.app == g_config.self_app)
      throw Stop{error::kFailed, Self() ? "the update is not this app" : "the descriptor is for another ticket"};

    const Value* urls = redeemed.Find("urls");
    std::vector<Url> sources;
    std::set<std::string> lowered;
    for (const installer::FileEntry& file : d.files) {
      Url url;
      const std::string link = urls && urls->IsObject() ? urls->String(file.sha256) : std::string();
      if (!ParseUrl(link, &url) || !g_config.download_hosts.count(url.host_utf8))
        throw Stop{error::kFailed, "the download is not on an allowed host"};
      // Windows paths ignore case: two that differ only in case would be one file.
      if (!lowered.insert(Lower(file.path)).second) throw Stop{error::kFailed, "two files differ only in case"};
      sources.push_back(std::move(url));
    }
    StopIfCancelled();

    // 2. The user says yes, to the name and publisher the server signed.
    State("confirming");
    const std::wstring name = mirror::Wide(d.name);
    const std::wstring details = L"From " + mirror::Wide(d.publisher) + L"\nVersion " + mirror::Wide(d.version) +
                                 L", " + Megabytes(d.TotalBytes());
    if (!confirmed_ &&
        !(Self() ? AskFromWorker(L"Update " + WindowTitle() + L"?", details, L"Update")
                 : AskFromWorker(L"Install " + name + L"?", details + L"\nFor this Windows user only.", L"Install")))
      throw Stop{error::kDenied, "the user said no"};

    // 3. The files, each one's size and SHA-256 checked as it arrives.
    StopIfCancelled();
    State("downloading");
    ULARGE_INTEGER free_bytes = {};
    MakeFolders(mirror::DataDirectory());
    if (GetDiskFreeSpaceExW(mirror::DataDirectory().c_str(), &free_bytes, nullptr, nullptr) &&
        free_bytes.QuadPart < d.TotalBytes() + 64ull * 1024 * 1024)
      throw Stop{error::kFailed, "not enough free space"};
    staging_ = mirror::DataDirectory() + L"\\installer-staging\\" + mirror::Wide(id);
    RemoveTree(staging_);
    if (!MakeFolders(staging_)) throw Stop{error::kFailed, "cannot write to " + mirror::Utf8(staging_)};
    total_bytes = d.TotalBytes();
    Progress(true);
    for (size_t i = 0; i < d.files.size(); ++i) Download(sources[i], d.files[i]);
    Progress(true);

    // 4. Executables keep their origin, so Windows still checks them. Not the shell's own update: its key
    //    already vouched for it, and a mark would make Windows ask about the shell at every start.
    State("verifying");
    for (size_t i = 0; i < d.files.size() && !Self(); ++i)
      if (IsExecutable(d.files[i].path)) MarkOfTheWeb(staging_ + L"\\" + Native(d.files[i].path), sources[i].without_query);

    // 5. In place.
    StopIfCancelled();
    State("installing");
    if (Self()) {
      ReplaceOwnExe(staging_ + L"\\" + Native(d.files[0].path));
      if (!confirmed_) {
        mirror::Post([] {
          if (Ask(WindowTitle() + L" is updated", L"Restart it now to use the new version.", L"Restart")) Restart();
        });
      }
      return;
    }
    MakeFolders(AppsFolder());
    const std::wstring target = AppsFolder() + L"\\" + mirror::Wide(d.app);
    const std::wstring old = target + L".old-" + mirror::Wide(id);
    if (Exists(target) && !MoveFileExW(target.c_str(), old.c_str(), 0))
      throw Stop{error::kFailed, "the installed copy is in use: close it and try again"};
    if (!MoveFileExW(staging_.c_str(), target.c_str(), 0)) {
      MoveFileExW(old.c_str(), target.c_str(), 0);
      throw Stop{error::kFailed, "cannot move the files into place"};
    }
    staging_.clear();
    RemoveTree(old);
    PutRecord(d.app, Value::Object()
                         .Set("version", d.version)
                         .Set("name", d.name)
                         .Set("publisher", d.publisher)
                         .Set("launch", d.LaunchPath()));
  }

  void Download(const Url& url, const installer::FileEntry& file) {
    const std::wstring path = staging_ + L"\\" + Native(file.path);
    const size_t slash = path.find_last_of(L'\\');
    if (!MakeFolders(path.substr(0, slash))) throw Stop{error::kFailed, "cannot write " + file.path};
    Http http;
    const int status = http.Open(url, L"GET", std::string(), &request_);
    if (status != 200) {
      request_.Release();
      StopIfCancelled();
      throw Stop{error::kFailed, status <= 0 ? "network: the download did not start"
                                             : "download: server " + std::to_string(status)};
    }
    const int64_t declared = http.Length();
    if (declared >= 0 && static_cast<uint64_t>(declared) != file.size) {
      request_.Release();
      throw Stop{error::kFailed, "download: the server sends " + std::to_string(declared) + " bytes, not " +
                                     std::to_string(file.size)};
    }
    HANDLE out = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out == INVALID_HANDLE_VALUE) {
      request_.Release();
      throw Stop{error::kFailed, "cannot write " + file.path};
    }
    Sha256 hash;
    uint64_t got = 0;
    std::vector<char> buffer(64 * 1024);
    const char* failure = nullptr;
    while (true) {
      const int64_t read = http.Read(buffer.data(), static_cast<DWORD>(buffer.size()));
      if (read < 0) { failure = "network: the download broke off"; break; }
      if (read == 0) break;
      if (cancelled_) { failure = "cancelled"; break; }
      got += static_cast<uint64_t>(read);
      if (got > file.size) { failure = "download: more bytes than the descriptor says"; break; }
      hash.Update(buffer.data(), static_cast<size_t>(read));
      DWORD written = 0;
      if (!WriteFile(out, buffer.data(), static_cast<DWORD>(read), &written, nullptr) || written != read) {
        failure = "cannot write the download";
        break;
      }
      done_bytes += static_cast<uint64_t>(read);
      Progress(false);
    }
    request_.Release();
    CloseHandle(out);
    StopIfCancelled();
    if (failure) throw Stop{error::kFailed, failure};
    if (got != file.size) throw Stop{error::kFailed, "download: " + std::to_string(got) + " bytes, not " + std::to_string(file.size)};
    if (hash.Hex() != file.sha256) throw Stop{error::kFailed, "download: the SHA-256 does not match"};
  }

  // The running exe can be renamed, not overwritten: it moves aside to .old (deleted at the next start).
  void ReplaceOwnExe(const std::wstring& fresh) {
    wchar_t own[MAX_PATH * 2];
    const DWORD length = GetModuleFileNameW(nullptr, own, MAX_PATH * 2);
    if (!length || length >= MAX_PATH * 2) throw Stop{error::kFailed, "cannot find this app's own file"};
    const std::wstring old = std::wstring(own) + L".old";
    DeleteFileW(old.c_str());
    if (!MoveFileExW(own, old.c_str(), 0))
      throw Stop{error::kFailed, "this app's folder is not writable: download the new version from the site"};
    if (!MoveFileExW(fresh.c_str(), own, MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH)) {
      MoveFileExW(old.c_str(), own, 0);
      throw Stop{error::kFailed, "cannot put the new version in place"};
    }
  }

  const std::string ticket_;
  const bool confirmed_;
  std::atomic<bool> cancelled_{false};
  std::atomic<HWND> dialog_{nullptr};
  Cancellable request_;
  std::wstring staging_;
  ULONGLONG last_progress_ = 0;
  std::mutex mutex_;
  std::string message_;
};

std::shared_ptr<Job> g_job;  // UI thread

bool Busy(const mirror::Reply& reply) {
  if (g_job && !g_job->finished) {
    reply.Fail(error::kFailed, "another install is running");
    return true;
  }
  return false;
}

// `required` and `blocked` hold back install, uninstall and launch.
bool HeldBack(const mirror::Reply& reply) {
  const std::string state = SelfStateName();
  if (state == "required" || state == "blocked") {
    reply.Fail(error::kUpdateRequired, "update this app first");
    return true;
  }
  return false;
}

// The window goes first: a second launch while it exists would only bring it to the front.
void Restart() {
  wchar_t own[MAX_PATH * 2];
  const DWORD length = GetModuleFileNameW(nullptr, own, MAX_PATH * 2);
  DestroyWindow(mirror::Window());
  if (!length || length >= MAX_PATH * 2) return;
  std::wstring command = L"\"" + std::wstring(own) + L"\"";
  STARTUPINFOW startup = {sizeof startup};
  PROCESS_INFORMATION process = {};
  if (CreateProcessW(own, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process)) {
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
  }
}

// --- the update screen (the kill switch) ------------------------------------------------------------------

bool g_blocked_showing = false;

// The page hidden, and a task dialog that offers only the update, until it works or the user quits.
void ShowBlocked() {
  if (g_blocked_showing) return;
  g_blocked_showing = true;
  mirror::SetPageVisible(false);
  std::wstring problem;
  while (true) {
    const std::wstring title = WindowTitle();
    const std::wstring main = L"This version of " + title + L" can no longer be used";
    const std::wstring content = L"Update to continue." + (problem.empty() ? L"" : L"\n\n" + problem);
    TASKDIALOG_BUTTON buttons[] = {{IDOK, L"Update"}, {IDCANCEL, L"Quit"}};
    TASKDIALOGCONFIG config = {sizeof config};
    config.hwndParent = mirror::Window();
    config.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW;
    config.pszWindowTitle = title.c_str();
    config.pszMainInstruction = main.c_str();
    config.pszContent = content.c_str();
    config.cButtons = 2;
    config.pButtons = buttons;
    int pressed = IDCANCEL;
    TaskDialogIndirect(&config, &pressed, nullptr, nullptr);
    if (pressed != IDOK) {
      PostMessageW(mirror::Window(), WM_CLOSE, 0, 0);
      return;
    }
    if (!g_job || g_job->finished) {
      g_job = std::make_shared<Job>(std::string(), true);
      g_job->Start();
    }
    // Progress, until the job ends.
    std::shared_ptr<Job> job = g_job;
    const std::wstring updating = L"Updating " + title;
    TASKDIALOGCONFIG progress = {sizeof progress};
    progress.hwndParent = mirror::Window();
    progress.dwFlags = TDF_POSITION_RELATIVE_TO_WINDOW | TDF_SHOW_PROGRESS_BAR | TDF_CALLBACK_TIMER;
    progress.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    progress.pszWindowTitle = title.c_str();
    progress.pszMainInstruction = updating.c_str();
    progress.lpCallbackData = reinterpret_cast<LONG_PTR>(job.get());
    progress.pfCallback = [](HWND window, UINT note, WPARAM, LPARAM, LONG_PTR data) -> HRESULT {
      auto* running = reinterpret_cast<Job*>(data);
      if (note == TDN_TIMER) {
        const uint64_t total = running->total_bytes;
        SendMessageW(window, TDM_SET_PROGRESS_BAR_POS, total ? static_cast<WPARAM>(running->done_bytes * 100 / total) : 0, 0);
        if (running->finished) SendMessageW(window, TDM_CLICK_BUTTON, IDCANCEL, 0);
      }
      if (note == TDN_BUTTON_CLICKED && !running->finished) running->Cancel();
      return S_OK;
    };
    TaskDialogIndirect(&progress, nullptr, nullptr, nullptr);
    while (!job->finished) Sleep(50);  // a cancel lands within a read; nothing is left running behind us
    if (job->succeeded) {
      Restart();
      return;
    }
    problem = mirror::Wide(job->Message());
  }
}

// --- the update question ----------------------------------------------------------------------------------

std::atomic<bool> g_checking{false};

// Asks the server whether this build is current, on a thread; `then` runs on the UI thread after.
void CheckSelfUpdate(std::function<void()> then) {
  if (g_checking.exchange(true) && !then) return;
  std::thread([then = std::move(then)] {
    try {
      Cancellable request;
      const Value answer = Exchange(UpdateUrl(), L"GET", std::string(), &request);
      const std::string state = answer.String("state");
      if (state == "ok" || state == "available" || state == "required" || state == "blocked") {
        const Value* version = answer.Find("version");
        PutSelfState(state, version && version->IsString() ? *version : Value());
      }
    } catch (const Stop& stop) {
      OutputDebugStringA(("native-mirror-installer: update check: " + stop.message + "\n").c_str());
    }
    g_checking = false;
    mirror::Post([then] {
      if (SelfStateName() == "blocked") ShowBlocked();
      if (then) then();
    });
  }).detach();
}

// --- the ops ----------------------------------------------------------------------------------------------

bool ValidProduct(const std::string& app) {
  if (app.empty() || app.size() > 64 || app == "." || app == "..") return false;
  for (char c : app)
    if (!isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '_' && c != '-') return false;
  return true;
}

// The record for args.app, when this shell installed it and its launch file is still there.
Value InstalledRecord(const Value& args, const mirror::Reply& reply, std::string* app) {
  *app = args.String("app");
  if (!ValidProduct(*app)) {
    reply.Fail(error::kBadRequest, "app is a product id");
    return Value();
  }
  Value record = Record(*app);
  if (!record.IsObject() ||
      !Exists(AppsFolder() + L"\\" + mirror::Wide(*app) + L"\\" + Native(record.String("launch")))) {
    reply.Fail(error::kFailed, "not installed by this app");
    return Value();
  }
  return record;
}

void Installed(const Value&, mirror::Reply reply) {
  Value out = Value::Array();
  std::vector<std::string> gone;
  {
    std::lock_guard<std::mutex> lock(g_records_mutex);
    const Value records = ReadRecords();
    for (const auto& [app, record] : records.Find("apps")->Members()) {
      if (Exists(AppsFolder() + L"\\" + mirror::Wide(app) + L"\\" + Native(record.String("launch")))) {
        out.Push(Value::Object().Set("app", app).Set("version", record.String("version")).Set("package", nullptr));
      } else {
        gone.push_back(app);
      }
    }
  }
  for (const std::string& app : gone) RemoveRecord(app);
  reply.Ok(std::move(out));
}

void Install(const Value& args, mirror::Reply reply) {
  const std::string ticket = args.String("ticket");
  bool ok = ticket.size() >= 32 && ticket.size() <= 128;
  for (char c : ticket) ok = ok && (isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_');
  if (!ok) {
    reply.Fail(error::kBadRequest, "ticket is base64url, 32 to 128 characters");
    return;
  }
  if (HeldBack(reply) || Busy(reply)) return;
  g_job = std::make_shared<Job>(ticket, false);
  reply.Ok(Value::Object().Set("job", g_job->id));
  g_job->Start();
}

void CancelJob(const Value& args, mirror::Reply reply) {
  const std::string id = args.String("job");
  if (id.size() != 16) {
    reply.Fail(error::kBadRequest, "job is the id install answered");
    return;
  }
  if (g_job && g_job->id == id) g_job->Cancel();
  reply.Ok();
}

void Uninstall(const Value& args, mirror::Reply reply) {
  std::string app;
  const Value record = InstalledRecord(args, reply, &app);
  if (!record.IsObject() || HeldBack(reply)) return;
  if (!Ask(L"Remove " + mirror::Wide(record.String("name")) + L"?",
           L"From " + mirror::Wide(record.String("publisher")) + L"\nIts files are deleted from this computer.",
           L"Remove")) {
    reply.Fail(error::kDenied, "the user said no");
    return;
  }
  // Moved aside first, so a running copy stops it cleanly; then deleted off the UI thread.
  const std::wstring folder = AppsFolder() + L"\\" + mirror::Wide(app);
  const std::wstring doomed = mirror::DataDirectory() + L"\\installer-staging\\removed-" + mirror::Wide(NewJobId());
  MakeFolders(mirror::DataDirectory() + L"\\installer-staging");
  if (!MoveFileExW(folder.c_str(), doomed.c_str(), 0)) {
    reply.Fail(error::kFailed, "it is in use: close it and try again");
    return;
  }
  RemoveRecord(app);
  std::thread([doomed] { RemoveTree(doomed); }).detach();
  reply.Ok();
}

void Launch(const Value& args, mirror::Reply reply) {
  std::string app;
  const Value record = InstalledRecord(args, reply, &app);
  if (!record.IsObject() || HeldBack(reply)) return;
  if (!Ask(L"Open " + mirror::Wide(record.String("name")) + L"?", L"From " + mirror::Wide(record.String("publisher")),
           L"Open")) {
    reply.Fail(error::kDenied, "the user said no");
    return;
  }
  const std::wstring folder = AppsFolder() + L"\\" + mirror::Wide(app);
  const std::wstring file = folder + L"\\" + Native(record.String("launch"));
  SHELLEXECUTEINFOW run = {sizeof run};
  run.hwnd = mirror::Window();
  run.lpFile = file.c_str();
  run.lpDirectory = folder.c_str();
  run.nShow = SW_SHOWNORMAL;
  if (!ShellExecuteExW(&run)) {
    reply.Fail(GetLastError() == ERROR_CANCELLED ? error::kDenied : error::kFailed,
               GetLastError() == ERROR_CANCELLED ? "the user said no" : "it did not open");
    return;
  }
  reply.Ok();
}

Value SelfStatus() {
  const Value state = SelfState();
  const Value* version = state.Find("version");
  return Value::Object().Set("state", state.String("state")).Set("version", version ? *version : Value());
}

void SelfUpdate(const Value& args, mirror::Reply reply) {
  const std::string action = args.String("action");
  if (action == "status") {
    int64_t checked = 0;
    const Value* when = SelfState().Find("checked");
    if (!when || !when->AsInteger(&checked) || Now() - checked > kDaySeconds) {
      CheckSelfUpdate([reply] { reply.Ok(SelfStatus()); });
    } else {
      reply.Ok(SelfStatus());
    }
  } else if (action == "start") {
    if (g_config.self_app.empty()) {
      reply.Fail(error::kUnavailable, "app.json installer has no self_app");
      return;
    }
    if (Busy(reply)) return;
    g_job = std::make_shared<Job>(std::string(), false);
    reply.Ok(Value::Object().Set("job", g_job->id));
    g_job->Start();
  } else {
    reply.Fail(error::kBadRequest, "action is status or start");
  }
}

bool ReadConfig() {
  const Value* config = mirror::Config("installer");
  if (!config || !config->IsObject()) return false;
  g_config.api = config->String("api");
  while (!g_config.api.empty() && g_config.api.back() == '/') g_config.api.pop_back();
  g_config.keys = config->String("keys");
  g_config.self_app = config->String("self_app");
  const Value* hosts = config->Find("download_hosts");
  if (hosts && hosts->IsArray())
    for (const Value& host : hosts->Items())
      if (host.IsString() && !host.AsString().empty()) g_config.download_hosts.insert(Lower(host.AsString()));
  // A wrong block is the build's mistake, never the user's: say which, and stop before the page loads.
  Url api;
  std::map<std::string, std::vector<uint8_t>> keys;
  std::string why;
  if (!ParseUrl(g_config.api, &api)) why = "installer.api must be an https URL";
  else if (g_config.download_hosts.empty()) why = "installer.download_hosts must list the hosts the files come from";
  else installer::ParseKeys(g_config.keys, &keys, &why);
  if (!why.empty()) {
    MessageBoxW(mirror::Window(), mirror::Wide("app.json " + why + ".").c_str(),
                L"native-mirror-installer", MB_ICONERROR);
    ExitProcess(1);
  }
  return true;
}

}  // namespace

// Called once by the shell, on the UI thread, before the page loads (installer.extension.json "register").
void NativeMirrorInstallerRegister() {
  if (!ReadConfig()) return;
  wchar_t own[MAX_PATH * 2];
  if (GetModuleFileNameW(nullptr, own, MAX_PATH * 2)) DeleteFileW((std::wstring(own) + L".old").c_str());
  RemoveTree(mirror::DataDirectory() + L"\\installer-staging");

  mirror::RegisterOp("installed", Installed);
  mirror::RegisterOp("install", Install);
  mirror::RegisterOp("cancel", CancelJob);
  mirror::RegisterOp("uninstall", Uninstall);
  mirror::RegisterOp("launch", Launch);
  mirror::RegisterOp("self_update", SelfUpdate);
  for (const char* ability : {"install", "uninstall", "launch", "self_update"}) mirror::RegisterAbility(ability);

  if (SelfStateName() == "blocked") mirror::Post(ShowBlocked);
  CheckSelfUpdate(nullptr);
  // Once a day after that, for a shell left open.
  std::thread([] {
    while (true) {
      Sleep(60 * 60 * 1000);
      int64_t checked = 0;
      const Value* when = SelfState().Find("checked");
      if (!when || !when->AsInteger(&checked) || Now() - checked > kDaySeconds) CheckSelfUpdate(nullptr);
    }
  }).detach();
}
