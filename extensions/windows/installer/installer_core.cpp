// native-mirror-installer — Ed25519 verification, the descriptor's rules, SHA-256. See installer_core.h.
//
// The Ed25519 arithmetic is TweetNaCl's (public domain: Bernstein, van Gastel, Janssen, Lange, Schwabe, Smetsers),
// the verify half of crypto_sign_open, with the field constants computed at start instead of written out. Two
// checks TweetNaCl leaves out are added, as RFC 8032 asks: S below the group order, and a public key whose y is
// below p. SHA-512 and SHA-256 come from BCrypt.

#include "installer_core.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>
#include <cctype>

namespace installer {
namespace {

// --- hashing ------------------------------------------------------------------------------------------

bool Hash(LPCWSTR algorithm, const void* data, size_t length, uint8_t* out, ULONG out_length) {
  BCRYPT_ALG_HANDLE provider = nullptr;
  if (BCryptOpenAlgorithmProvider(&provider, algorithm, nullptr, 0) != 0) return false;
  const bool ok = BCryptHash(provider, nullptr, 0, static_cast<PUCHAR>(const_cast<void*>(data)),
                             static_cast<ULONG>(length), out, out_length) == 0;
  BCryptCloseAlgorithmProvider(provider, 0);
  return ok;
}

std::string Hex(const uint8_t* bytes, size_t length) {
  static const char kDigits[] = "0123456789abcdef";
  std::string out(length * 2, '0');
  for (size_t i = 0; i < length; ++i) {
    out[2 * i] = kDigits[bytes[i] >> 4];
    out[2 * i + 1] = kDigits[bytes[i] & 0xf];
  }
  return out;
}

// --- GF(2^255 - 19), sixteen 16-bit limbs (TweetNaCl) ------------------------------------------------------

using Gf = int64_t[16];

void Set(Gf r, const Gf a) { for (int i = 0; i < 16; ++i) r[i] = a[i]; }

void Small(Gf r, uint32_t v) {
  for (int i = 0; i < 16; ++i) r[i] = 0;
  r[0] = v & 0xffff;
  r[1] = v >> 16;
}

void Carry(Gf o) {
  for (int i = 0; i < 16; ++i) {
    o[i] += (int64_t{1} << 16);
    const int64_t c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= c << 16;
  }
}

void Select(Gf p, Gf q, int b) {
  const int64_t c = ~(static_cast<int64_t>(b) - 1);
  for (int i = 0; i < 16; ++i) {
    const int64_t t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

void Pack(uint8_t* o, const Gf n) {
  Gf m, t;
  Set(t, n);
  Carry(t);
  Carry(t);
  Carry(t);
  for (int j = 0; j < 2; ++j) {
    m[0] = t[0] - 0xffed;
    for (int i = 1; i < 15; ++i) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    const int b = static_cast<int>((m[15] >> 16) & 1);
    m[14] &= 0xffff;
    Select(t, m, 1 - b);
  }
  for (int i = 0; i < 16; ++i) {
    o[2 * i] = static_cast<uint8_t>(t[i] & 0xff);
    o[2 * i + 1] = static_cast<uint8_t>(t[i] >> 8);
  }
}

bool Equal(const Gf a, const Gf b) {
  uint8_t c[32], d[32];
  Pack(c, a);
  Pack(d, b);
  return std::memcmp(c, d, 32) == 0;
}

uint8_t Parity(const Gf a) {
  uint8_t d[32];
  Pack(d, a);
  return d[0] & 1;
}

void Unpack(Gf o, const uint8_t* n) {
  for (int i = 0; i < 16; ++i) o[i] = n[2 * i] + (static_cast<int64_t>(n[2 * i + 1]) << 8);
  o[15] &= 0x7fff;
}

void Add(Gf o, const Gf a, const Gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i]; }
void Sub(Gf o, const Gf a, const Gf b) { for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i]; }

void Mul(Gf o, const Gf a, const Gf b) {
  int64_t t[31] = {};
  for (int i = 0; i < 16; ++i)
    for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
  for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
  for (int i = 0; i < 16; ++i) o[i] = t[i];
  Carry(o);
  Carry(o);
}

void Square(Gf o, const Gf a) { Mul(o, a, a); }

void Invert(Gf o, const Gf in) {
  Gf c;
  Set(c, in);
  for (int a = 253; a >= 0; --a) {
    Square(c, c);
    if (a != 2 && a != 4) Mul(c, c, in);
  }
  Set(o, c);
}

// in^((p - 5) / 8)
void Pow2523(Gf o, const Gf in) {
  Gf c;
  Set(c, in);
  for (int a = 250; a >= 0; --a) {
    Square(c, c);
    if (a != 1) Mul(c, c, in);
  }
  Set(o, c);
}

struct Constants {
  Gf zero = {}, one = {}, d = {}, d2 = {}, sqrt_m1 = {};
  Gf base[4] = {};
};

bool Decode(Gf r[4], const uint8_t p[32], const Constants& k, bool negate);

const Constants& K() {
  static const Constants constants = [] {
    Constants k;
    Small(k.one, 1);
    // d = -121665 / 121666
    Gf num, den;
    Small(num, 121665);
    Small(den, 121666);
    Invert(den, den);
    Mul(k.d, num, den);
    Sub(k.d, k.zero, k.d);
    Add(k.d2, k.d, k.d);
    // sqrt(-1) = 2^((p - 1) / 4); the exponent is 2^253 - 5: every bit below 253 set but bit 2.
    Gf two;
    Small(two, 2);
    Set(k.sqrt_m1, two);
    for (int a = 251; a >= 0; --a) {
      Square(k.sqrt_m1, k.sqrt_m1);
      if (a != 2) Mul(k.sqrt_m1, k.sqrt_m1, two);
    }
    // The base point, from its encoding: y = 4/5, x even.
    uint8_t encoded[32];
    encoded[0] = 0x58;
    std::memset(encoded + 1, 0x66, 31);
    Decode(k.base, encoded, k, false);
    return k;
  }();
  return constants;
}

void PointAdd(Gf p[4], Gf q[4], const Constants& k) {
  Gf a, b, c, d, t, e, f, g, h;
  Sub(a, p[1], p[0]);
  Sub(t, q[1], q[0]);
  Mul(a, a, t);
  Add(b, p[0], p[1]);
  Add(t, q[0], q[1]);
  Mul(b, b, t);
  Mul(c, p[3], q[3]);
  Mul(c, c, k.d2);
  Mul(d, p[2], q[2]);
  Add(d, d, d);
  Sub(e, b, a);
  Sub(f, d, c);
  Add(g, d, c);
  Add(h, b, a);
  Mul(p[0], e, f);
  Mul(p[1], h, g);
  Mul(p[2], g, f);
  Mul(p[3], e, h);
}

void PointPack(uint8_t* r, Gf p[4]) {
  Gf tx, ty, zi;
  Invert(zi, p[2]);
  Mul(tx, p[0], zi);
  Mul(ty, p[1], zi);
  Pack(r, ty);
  r[31] ^= Parity(tx) << 7;
}

// p = s * q; q is spent.
void ScalarMult(Gf p[4], Gf q[4], const uint8_t* s, const Constants& k) {
  Set(p[0], k.zero);
  Set(p[1], k.one);
  Set(p[2], k.one);
  Set(p[3], k.zero);
  for (int i = 255; i >= 0; --i) {
    const int b = (s[i / 8] >> (i & 7)) & 1;
    for (int j = 0; j < 4; ++j) Select(p[j], q[j], b);
    PointAdd(q, p, k);
    PointAdd(p, p, k);
    for (int j = 0; j < 4; ++j) Select(p[j], q[j], b);
  }
}

// TweetNaCl's unpackneg (negate = true gives -P), plus the RFC's refusals: y not below p, and x = 0 with the
// sign bit set.
bool Decode(Gf r[4], const uint8_t p[32], const Constants& k, bool negate) {
  uint8_t y_bytes[32];
  std::memcpy(y_bytes, p, 32);
  y_bytes[31] &= 0x7f;
  Gf y_check;
  Unpack(y_check, y_bytes);
  uint8_t canonical[32];
  Pack(canonical, y_check);
  if (std::memcmp(canonical, y_bytes, 32) != 0) return false;

  Gf t, chk, num, den, den2, den4, den6;
  Set(r[2], k.one);
  Unpack(r[1], p);
  Square(num, r[1]);
  Mul(den, num, k.d);
  Sub(num, num, r[2]);
  Add(den, r[2], den);
  Square(den2, den);
  Square(den4, den2);
  Mul(den6, den4, den2);
  Mul(t, den6, num);
  Mul(t, t, den);
  Pow2523(t, t);
  Mul(t, t, num);
  Mul(t, t, den);
  Mul(t, t, den);
  Mul(r[0], t, den);
  Square(chk, r[0]);
  Mul(chk, chk, den);
  if (!Equal(chk, num)) Mul(r[0], r[0], k.sqrt_m1);
  Square(chk, r[0]);
  Mul(chk, chk, den);
  if (!Equal(chk, num)) return false;
  const int sign = p[31] >> 7;
  if (sign == 1 && Equal(r[0], k.zero)) return false;
  // Make x's parity equal the sign bit, then negate it for -P.
  if (Parity(r[0]) != sign) Sub(r[0], k.zero, r[0]);
  if (negate) Sub(r[0], k.zero, r[0]);
  Mul(r[3], r[0], r[1]);
  return true;
}

const int64_t kL[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                        0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

void ModL(uint8_t* r, int64_t x[64]) {
  int64_t carry;
  int64_t i, j;
  for (i = 63; i >= 32; --i) {
    carry = 0;
    for (j = i - 32; j < i - 12; ++j) {
      x[j] += carry - 16 * x[i] * kL[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry * 256;
    }
    x[j] += carry;
    x[i] = 0;
  }
  carry = 0;
  for (j = 0; j < 32; ++j) {
    x[j] += carry - (x[31] >> 4) * kL[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (j = 0; j < 32; ++j) x[j] -= carry * kL[j];
  for (i = 0; i < 32; ++i) {
    x[i + 1] += x[i] >> 8;
    r[i] = static_cast<uint8_t>(x[i] & 255);
  }
}

// S < L, compared as little-endian numbers.
bool BelowOrder(const uint8_t s[32]) {
  for (int i = 31; i >= 0; --i) {
    if (s[i] < kL[i]) return true;
    if (s[i] > kL[i]) return false;
  }
  return false;
}

// --- the descriptor ---------------------------------------------------------------------------------------

bool AllOf(const std::string& s, size_t min, size_t max, bool (*ok)(char)) {
  if (s.size() < min || s.size() > max) return false;
  return std::all_of(s.begin(), s.end(), ok);
}

bool IsHexLower(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
bool IsDigit(char c) { return c >= '0' && c <= '9'; }
bool IsProductChar(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-'; }
bool IsTokenChar(char c) { return IsProductChar(c) || c == '+'; }

bool IsPackage(const std::string& s) {
  // [A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+
  size_t parts = 0;
  size_t start = 0;
  while (true) {
    const size_t dot = s.find('.', start);
    const std::string part = s.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
    if (part.empty() || !std::isalpha(static_cast<unsigned char>(part[0]))) return false;
    for (char c : part)
      if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') return false;
    ++parts;
    if (dot == std::string::npos) break;
    start = dot + 1;
  }
  return parts >= 2;
}

// A name or publisher: 1 to 128 characters (UTF-16 units, as Java counts), none a control character.
bool IsText(const std::string& s) {
  const int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
  if (s.empty() || units <= 0 || units > 128) return false;
  for (unsigned char c : s)
    if (c < 0x20 || c == 0x7f) return false;
  // C1 controls, U+0080..U+009F, are C2 80..C2 9F in UTF-8.
  for (size_t i = 0; i + 1 < s.size(); ++i)
    if (static_cast<unsigned char>(s[i]) == 0xc2 && static_cast<unsigned char>(s[i + 1]) >= 0x80 &&
        static_cast<unsigned char>(s[i + 1]) <= 0x9f)
      return false;
  return true;
}

bool IsDevice(std::string part) {
  const size_t dot = part.find('.');
  if (dot != std::string::npos) part = part.substr(0, dot);
  for (char& c : part) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (part == "con" || part == "prn" || part == "aux" || part == "nul") return true;
  return part.size() == 4 && (part.compare(0, 3, "com") == 0 || part.compare(0, 3, "lpt") == 0) && IsDigit(part[3]);
}

bool EndsWith(const std::string& s, const std::string& tail) {
  return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
}

std::string Lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool Fail(std::string* why, const std::string& what) {
  if (why) *why = what;
  return false;
}

}  // namespace

// --- public -----------------------------------------------------------------------------------------------

bool Ed25519Verify(const uint8_t public_key[32], const uint8_t* message, size_t length, const uint8_t signature[64]) {
  const Constants& k = K();
  if (!BelowOrder(signature + 32)) return false;
  Gf p[4], q[4];
  if (!Decode(q, public_key, k, true)) return false;

  std::vector<uint8_t> input(64 + length);
  std::memcpy(input.data(), signature, 32);
  std::memcpy(input.data() + 32, public_key, 32);
  if (length) std::memcpy(input.data() + 64, message, length);
  uint8_t h[64];
  if (!Hash(BCRYPT_SHA512_ALGORITHM, input.data(), input.size(), h, sizeof h)) return false;
  int64_t x[64];
  for (int i = 0; i < 64; ++i) x[i] = h[i];
  uint8_t reduced[32];
  ModL(reduced, x);

  // [h](-A) + [S]B must encode to R.
  ScalarMult(p, q, reduced, k);
  Gf b[4];
  for (int i = 0; i < 4; ++i) Set(b[i], k.base[i]);
  ScalarMult(q, b, signature + 32, k);
  PointAdd(p, q, k);
  uint8_t t[32];
  PointPack(t, p);
  return std::memcmp(t, signature, 32) == 0;
}

std::string Sha256Hex(const void* data, size_t length) {
  uint8_t digest[32];
  if (!Hash(BCRYPT_SHA256_ALGORITHM, data, length, digest, sizeof digest)) return std::string();
  return Hex(digest, sizeof digest);
}

bool Base64Decode(const std::string& text, std::vector<uint8_t>* out) {
  out->clear();
  std::string body = text;
  size_t pad = 0;
  while (!body.empty() && body.back() == '=' && pad < 2) {
    body.pop_back();
    ++pad;
  }
  if ((body.size() + pad) % 4 != 0 && pad != 0) return false;
  if (body.size() % 4 == 1) return false;
  uint32_t buffer = 0;
  int bits = 0;
  for (char c : body) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
    else if (c >= '0' && c <= '9') v = c - '0' + 52;
    else if (c == '+') v = 62;
    else if (c == '/') v = 63;
    else return false;
    buffer = (buffer << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out->push_back(static_cast<uint8_t>((buffer >> bits) & 0xff));
    }
  }
  // Leftover bits must be zero, as a canonical encoder writes them.
  return (buffer & ((1u << bits) - 1)) == 0;
}

uint64_t Descriptor::TotalBytes() const {
  uint64_t total = 0;
  for (const FileEntry& file : files) total += file.size;
  return total;
}

std::string Descriptor::LaunchPath() const {
  if (!entry.empty()) return entry;
  return kind == "exe" ? files.front().path : std::string();
}

bool ParseKeys(const std::string& keys, std::map<std::string, std::vector<uint8_t>>* out, std::string* why) {
  out->clear();
  size_t start = 0;
  while (start < keys.size()) {
    const size_t end = keys.find_first_of(", \t\r\n", start);
    const std::string item = keys.substr(start, end == std::string::npos ? std::string::npos : end - start);
    start = end == std::string::npos ? keys.size() : end + 1;
    if (item.empty()) continue;
    const size_t colon = item.find(':');
    std::vector<uint8_t> key;
    if (colon == std::string::npos || colon == 0 || !Base64Decode(item.substr(colon + 1), &key) || key.size() != 32)
      return Fail(why, "installer.keys: " + item + " is not kid:base64 of a 32-byte key");
    (*out)[item.substr(0, colon)] = key;
  }
  if (out->empty()) return Fail(why, "installer.keys is empty");
  return true;
}

bool VerifySignature(const std::string& text, const std::string& kid, const std::string& signature_base64,
                     const std::string& keys, std::string* why) {
  std::map<std::string, std::vector<uint8_t>> parsed;
  if (!ParseKeys(keys, &parsed, why)) return false;
  const auto key = parsed.find(kid);
  if (key == parsed.end()) return Fail(why, "no key " + kid + " in app.json installer.keys");
  std::vector<uint8_t> signature;
  if (!Base64Decode(signature_base64, &signature)) return Fail(why, "the signature is not base64");
  if (signature.size() != 64 || !Ed25519Verify(key->second.data(), reinterpret_cast<const uint8_t*>(text.data()),
                                               text.size(), signature.data()))
    return Fail(why, "the signature does not verify with key " + kid);
  return true;
}

bool IsSafePath(const std::string& path) {
  if (path.empty() || path.size() > 512 || path[0] == '/') return false;
  for (unsigned char c : path)
    if (c < 0x20 || c == 0x7f || std::strchr("\\<>:\"|?*", c) != nullptr) return false;
  size_t start = 0;
  while (true) {
    const size_t slash = path.find('/', start);
    const std::string part = path.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
    if (part.empty() || part == "." || part == ".." || part.back() == '.' || part.back() == ' ' || IsDevice(part))
      return false;
    if (slash == std::string::npos) return true;
    start = slash + 1;
  }
}

bool ParseDescriptor(const std::string& text, const std::string& platform, int64_t now, Descriptor* out,
                     std::string* why) {
  if (text.empty() || text.back() != '\n' || text.find('\r') != std::string::npos)
    return Fail(why, "lines end in \\n, and the last one too");
  std::vector<std::string> line;
  size_t start = 0;
  const std::string body = text.substr(0, text.size() - 1);
  while (true) {
    const size_t end = body.find('\n', start);
    line.push_back(body.substr(start, end == std::string::npos ? std::string::npos : end - start));
    if (end == std::string::npos) break;
    start = end + 1;
  }
  constexpr size_t kHeader = 14;
  if (line.size() < kHeader + 1) return Fail(why, "too few lines");
  for (const std::string& each : line)
    if (!each.empty() && each.back() == ' ') return Fail(why, "a line ends in a space");
  if (line[0] != "native-mirror-install-v1") return Fail(why, "not native-mirror-install-v1");
  if (!AllOf(line[1], 16, 16, IsHexLower)) return Fail(why, "bad ticket id");
  if (!AllOf(line[2], 1, 15, IsDigit)) return Fail(why, "bad expires");
  const int64_t expires = std::stoll(line[2]);
  if (expires <= now) return Fail(why, "expired");
  if (!AllOf(line[3], 1, 64, IsProductChar) || line[3] == "." || line[3] == "..") return Fail(why, "bad app");
  if (!IsText(line[4])) return Fail(why, "bad name");
  if (!IsText(line[5])) return Fail(why, "bad publisher");
  if (line[6] != platform) return Fail(why, "for " + line[6] + ", not " + platform);
  if (!AllOf(line[7], 1, 64, IsTokenChar)) return Fail(why, "bad arch");
  if (!AllOf(line[8], 1, 64, IsTokenChar)) return Fail(why, "bad version");
  const std::string& kind = line[9];
  const bool kind_ok = platform == "android" ? kind == "apk" : (kind == "exe" || kind == "depot");
  if (!kind_ok) return Fail(why, "bad kind for " + platform);
  if (line[10] != "-" && !IsPackage(line[10])) return Fail(why, "bad package");
  if (line[11] != "-" && !AllOf(line[11], 64, 64, IsHexLower)) return Fail(why, "bad signer");
  if (line[12] != "-" && !IsSafePath(line[12])) return Fail(why, "bad entry");
  if (!AllOf(line[13], 1, 15, IsDigit)) return Fail(why, "bad file count");
  const int64_t count = std::stoll(line[13]);
  if (count < 1 || count > 10000 || line.size() != kHeader + static_cast<size_t>(count))
    return Fail(why, "the file count does not match the file lines");

  Descriptor d;
  d.ticket_id = line[1];
  d.expires = expires;
  d.app = line[3];
  d.name = line[4];
  d.publisher = line[5];
  d.platform = line[6];
  d.arch = line[7];
  d.version = line[8];
  d.kind = kind;
  d.package = line[10] == "-" ? "" : line[10];
  d.signer = line[11] == "-" ? "" : line[11];
  d.entry = line[12] == "-" ? "" : line[12];
  for (size_t i = kHeader; i < line.size(); ++i) {
    const std::string& row = line[i];
    const size_t tab1 = row.find('\t');
    const size_t tab2 = tab1 == std::string::npos ? std::string::npos : row.find('\t', tab1 + 1);
    const std::string number = std::to_string(i - kHeader + 1);
    if (tab2 == std::string::npos || row.find('\t', tab2 + 1) != std::string::npos)
      return Fail(why, "file line " + number);
    FileEntry file;
    file.path = row.substr(0, tab1);
    const std::string size = row.substr(tab1 + 1, tab2 - tab1 - 1);
    file.sha256 = row.substr(tab2 + 1);
    if (!IsSafePath(file.path) || !AllOf(size, 1, 15, IsDigit) || !AllOf(file.sha256, 64, 64, IsHexLower))
      return Fail(why, "file line " + number);
    file.size = std::stoull(size);
    // Sorted by path, bytewise (std::string compares as unsigned char), each once.
    if (!d.files.empty() && d.files.back().path.compare(file.path) >= 0)
      return Fail(why, "the files are not sorted by path, or one is listed twice");
    d.files.push_back(std::move(file));
  }

  if (kind == "apk") {
    if (d.files.size() != 1 || !EndsWith(Lower(d.files[0].path), ".apk")) return Fail(why, "an apk is one .apk file");
  } else if (kind == "exe") {
    if (d.files.size() != 1 || !EndsWith(Lower(d.files[0].path), ".exe")) return Fail(why, "an exe is one .exe file");
    if (!d.entry.empty() && d.entry != d.files[0].path) return Fail(why, "the entry is not the exe");
  } else if (d.entry.empty()) {
    return Fail(why, "a depot names its entry");
  }
  if (!d.entry.empty() &&
      std::none_of(d.files.begin(), d.files.end(), [&](const FileEntry& f) { return f.path == d.entry; }))
    return Fail(why, "the entry is not one of the files");
  *out = std::move(d);
  return true;
}

std::string TicketId(const std::string& ticket) { return Sha256Hex(ticket.data(), ticket.size()).substr(0, 16); }

}  // namespace installer
