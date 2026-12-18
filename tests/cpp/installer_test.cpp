// The Windows side's checks: Ed25519 against tests/fixtures/ed25519_cases.txt, the shared vector end to end, and
// the descriptor rules against descriptor_cases.txt. `native-mirror-installer-ctrl test` compiles and runs it;
// it prints one line per group and exits 1 on any failure.

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "installer_core.h"

namespace {

int failures = 0;

void Fail(const std::string& what) {
  ++failures;
  std::printf("c++: FAIL %s\n", what.c_str());
}

std::vector<uint8_t> Bytes(const std::string& hex) {
  std::vector<uint8_t> out;
  if (hex == "-") return out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  return out;
}

std::vector<std::string> Lines(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::vector<std::string> out;
  std::string line;
  while (std::getline(in, line))
    if (!line.empty()) out.push_back(line);
  return out;
}

// One string field of the flat vector file, with the escapes it uses (\n, \t, \", \\) undone.
std::string JsonString(const std::string& json, const std::string& key) {
  const std::string marker = "\"" + key + "\"";
  size_t at = json.find(marker);
  at = json.find('"', json.find(':', at + marker.size()) + 1);
  std::string out;
  for (size_t i = at + 1; i < json.size() && json[i] != '"'; ++i) {
    if (json[i] == '\\') {
      const char next = json[++i];
      out += next == 'n' ? '\n' : next == 't' ? '\t' : next;
    } else {
      out += json[i];
    }
  }
  return out;
}

void Ed25519Cases(const std::string& file) {
  int count = 0;
  for (const std::string& line : Lines(file)) {
    std::istringstream parts(line);
    std::string key, message, signature, expected;
    parts >> key >> message >> signature >> expected;
    const std::vector<uint8_t> k = Bytes(key), m = Bytes(message), s = Bytes(signature);
    const bool got = installer::Ed25519Verify(k.data(), m.data(), m.size(), s.data());
    if (got != (expected == "1")) Fail("ed25519 case " + std::to_string(count + 1));
    ++count;
  }
  std::printf("c++: ed25519, %d cases\n", count);
}

void Vector(const std::string& file) {
  std::ifstream in(file, std::ios::binary);
  const std::string json((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  const std::string descriptor = JsonString(json, "descriptor");
  const std::string kid = JsonString(json, "kid");
  const std::string keys = kid + ":" + JsonString(json, "public_base64");
  const std::string signature = JsonString(json, "signature_base64");
  std::string why;
  if (!installer::VerifySignature(descriptor, kid, signature, keys, &why)) Fail("the shared vector is refused: " + why);
  installer::Descriptor parsed;
  if (!installer::ParseDescriptor(descriptor, "windows", 1700000000, &parsed, &why)) {
    Fail("the shared vector does not parse: " + why);
  } else {
    if (parsed.ticket_id != installer::TicketId(JsonString(json, "ticket"))) Fail("the ticket id binds");
    if (parsed.files.size() != 2 || parsed.TotalBytes() != 16) Fail("two files, 16 bytes");
    if (parsed.LaunchPath() != "game.exe") Fail("launches game.exe");
  }
  for (const std::string& wrong : {"other:" + JsonString(json, "public_base64"),
                                   kid + ":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", std::string()}) {
    if (installer::VerifySignature(descriptor, kid, signature, wrong, &why)) Fail("verified with keys '" + wrong + "'");
  }
  std::string changed = descriptor;
  changed.replace(changed.find("Darius"), 6, "Dariux");
  if (installer::VerifySignature(changed, kid, signature, keys, &why)) Fail("verified a changed descriptor");
  std::printf("c++: the shared vector\n");
}

void DescriptorCases(const std::string& file) {
  int count = 0;
  for (const std::string& line : Lines(file)) {
    std::istringstream parts(line);
    std::string verdict, platform, now, hex;
    parts >> verdict >> platform >> now >> hex;
    std::string reason;
    std::getline(parts, reason);
    const std::vector<uint8_t> bytes = Bytes(hex);
    const std::string text(bytes.begin(), bytes.end());
    installer::Descriptor parsed;
    std::string why;
    const bool accepted = installer::ParseDescriptor(text, platform, std::stoll(now), &parsed, &why);
    if (accepted != (verdict == "accept")) Fail("descriptor case '" + reason + "': expected " + verdict + ", " + why);
    ++count;
  }
  std::printf("c++: descriptors, %d cases\n", count);
}

// app.json installer.keys: a real list parses, a placeholder or a short key is refused.
void Keys() {
  const std::string key = "7T+z9T2cEHA+c0Yicw66HdtzDs63UJSr+ESbr+ocR2s=";
  const std::pair<std::string, int> cases[] = {
      {"test:" + key, 1}, {" a:" + key + ", b:" + key + " ", 2}, {"", -1}, {"  ", -1},
      {"REPLACE_WITH_release_keys_init", -1}, {"i1:" + key.substr(4), -1}, {":" + key, -1},
      {"i1:not*base64", -1}, {"test:" + key + ",broken", -1},
  };
  for (const auto& item : cases) {
    std::map<std::string, std::vector<uint8_t>> parsed;
    std::string why;
    const int got = installer::ParseKeys(item.first, &parsed, &why) ? static_cast<int>(parsed.size()) : -1;
    if (got != item.second) Fail("keys " + item.first);
  }
  std::printf("c++: keys, %d cases\n", static_cast<int>(sizeof cases / sizeof cases[0]));
}

}  // namespace

int main(int argc, char** argv) {
  const std::string fixtures = argc > 1 ? argv[1] : "tests/fixtures";
  Ed25519Cases(fixtures + "/ed25519_cases.txt");
  Vector(fixtures + "/install_descriptor_vector.json");
  DescriptorCases(fixtures + "/descriptor_cases.txt");
  Keys();
  if (failures) {
    std::printf("c++: %d failure(s)\n", failures);
    return 1;
  }
  std::printf("c++: all passed\n");
  return 0;
}
