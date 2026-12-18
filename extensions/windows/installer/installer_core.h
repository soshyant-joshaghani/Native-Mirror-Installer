// native-mirror-installer — the checks every install passes, with no window or network in sight: Ed25519, the
// descriptor's rules (CONTRACT.md, section 3), SHA-256. The Java side (Descriptor.java, Ed25519.java) applies
// exactly the same rules; tests/ runs both against the same cases.

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace installer {

// True when `signature` (64 bytes) is `public_key`'s (32 bytes) over `message`. S must be below the group order,
// and the key's y below p. Every value is public, so nothing here needs to run in constant time.
bool Ed25519Verify(const uint8_t public_key[32], const uint8_t* message, size_t length, const uint8_t signature[64]);

// SHA-256 (BCrypt), lowercase hex.
std::string Sha256Hex(const void* data, size_t length);

// Strict base64 (standard alphabet; padding optional). False on anything else.
bool Base64Decode(const std::string& text, std::vector<uint8_t>* out);

struct FileEntry {
  std::string path;  // relative, '/'-separated, checked by IsSafePath
  uint64_t size = 0;
  std::string sha256;  // lowercase hex
};

struct Descriptor {
  std::string ticket_id;
  int64_t expires = 0;
  std::string app, name, publisher, platform, arch, version, kind;
  std::string package, signer, entry;  // "" when the descriptor says "-"
  std::vector<FileEntry> files;

  uint64_t TotalBytes() const;
  // The file to launch: the entry, or an exe's one file. "" for an apk.
  std::string LaunchPath() const;
};

// Throws nothing; on refusal returns false with `why` saying which rule.
// app.json installer.keys: one or more "kid:base64" entries, comma or space separated, each a 32-byte Ed25519
// public key. Refuses an empty list or any entry that is not one, so a placeholder stops the shell at start.
bool ParseKeys(const std::string& keys, std::map<std::string, std::vector<uint8_t>>* out, std::string* why);

// The signature: by the key named `kid` in `keys`, over the descriptor's UTF-8 bytes.
bool VerifySignature(const std::string& text, const std::string& kid, const std::string& signature_base64,
                     const std::string& keys, std::string* why);

// The text: for `platform`, at `now` (unix seconds). The signature is checked first, separately.
bool ParseDescriptor(const std::string& text, const std::string& platform, int64_t now, Descriptor* out,
                     std::string* why);

// The kit's path rules, the same on every platform: relative, no "." or ".." or empty part, no drive, no
// backslash, no leading '/', none of <>:"|?* or a control character, no part ending in '.' or ' ', no device name.
bool IsSafePath(const std::string& path);

// The first 16 hex characters of the ticket's SHA-256: what the descriptor's second line must say.
std::string TicketId(const std::string& ticket);

}  // namespace installer
