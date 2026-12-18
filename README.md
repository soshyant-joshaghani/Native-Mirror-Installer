# Native-Mirror-Installer

An extension for [Native-Mirror](https://github.com/soshyant-joshaghani/Native-Mirror) (1.4.0 or later) that lets a
mirror install, update, open and remove the site's own apps, and update itself. The site's page asks; the shell
checks everything itself and asks the user natively before anything happens.

The page is not trusted. It hands the shell a one-use ticket and nothing else: the shell redeems it with the site's
server, verifies an Ed25519 signature over what to install against the keys baked into the build, downloads only
from the hosts the build names, checks every file's size and SHA-256, and shows the user the name and publisher
from the signed text, never from the page. [CONTRACT.md](./CONTRACT.md) is the whole agreement between the page,
the shell and the server.

| Platform | Language | What it uses |
|---|---|---|
| Android | Java, platform APIs only (no AndroidX) | `HttpURLConnection`, `PackageInstaller` sessions, the system's own install and uninstall dialogs |
| Windows | C++17 | WinHTTP, BCrypt, `TaskDialog`, a per-user folder (`%LOCALAPPDATA%\<id>\apps\<app>`), no elevation, Mark of the Web on what it installs |

Linux, macOS and iOS: none. Native-Mirror refuses extensions on Linux; the other two are not written.

```text
native-mirror-installer/
├── CONTRACT.md                  the channel ops, the two HTTP calls, the descriptor, app.json
├── extensions/android/          what goes into a copy's extensions/android/
├── extensions/windows/          what goes into a copy's extensions/windows/
├── tests/                       the shared vector and cases, and the Java and C++ checks
└── __ctrl__/                    install, update, test
```

## Putting it into a copy

```bat
__ctrl__\native-mirror-installer-ctrl.bat install E:\path\to\project\mirror      from this checkout
__ctrl__\native-mirror-installer-ctrl.bat update  E:\path\to\project\mirror      from GitHub, later on
__ctrl__\native-mirror-installer-ctrl.bat update  E:\path\to\project\mirror --check
```

(`__ctrl__/native-mirror-installer-ctrl.sh` on macOS and Linux. Python 3.11.4 or later, standard library only.)

Both copy `extensions/android/` and `extensions/windows/` into the copy's `extensions/`, and write
`extensions/installer.lock.json` with the hash of every file they put there, the same way Native-Mirror's
`kit.lock.json` works: a file you changed in the copy stops the update until `--force`, and a file is only removed
if an earlier install put it there. Native-Mirror's own `update` never touches `extensions/`.

Then, in the copy, give the stores that should carry the installer `"extensions": true` and the `installer` block
(in the store's `app`, so the other stores' builds stay plain mirrors):

```json
"official-ir": {
  "label": "example.ir",
  "platforms": { "android": { "format": "apk", "key": "sideload" }, "windows": { "format": "exe" } },
  "app": {
    "url": "https://example.ir",
    "installer": {
      "api": "https://api.example.ir/api/v1",
      "keys": "i20261219:BASE64PUBLICKEY",
      "download_hosts": ["files.example.ir"],
      "self_app": "example"
    }
  },
  "extensions": true
}
```

| Field | What |
|---|---|
| `api` | The server's API root; the shell calls `{api}/delivery/tickets/redeem` and `{api}/delivery/mirror/update`. `https://` (a `dev` build also takes `http://`) |
| `keys` | The public keys that sign descriptors: `kid:base64` of a 32-byte Ed25519 public key, comma or space separated. More than one lets a new key roll in before the old one goes. The private half lives on the server. **The shell refuses to start with an entry that is not a key**, so a placeholder cannot reach users unnoticed. With Herogram's ctrl, `release keys init --family install` makes the pair and prints this line |
| `download_hosts` | The only hosts files are downloaded from: the host of the server's presigned links (for Herogram, that of `MINIO_PUBLIC_BASE_URL`) |
| `self_app` | The server's id for this shell itself, for its own updates. Leave it out and `self_update` answers `unavailable` |

## What a build with it does

- `hello` lists `install`, `uninstall`, `launch` and `self_update` in `abilities`. The page shows its install
  buttons on that, never on the user agent.
- `install` with a ticket: redeem, verify, ask ("Install X? From Y"), download with progress, check, install. On
  Android the system's own installer asks again, as it always does; the APK must carry the package and signer the
  descriptor names, if it names them. On Windows the files go to `%LOCALAPPDATA%\<id>\apps\<app>`, and executables
  get Mark of the Web, so SmartScreen still checks them.
- `installed`, `launch` and `uninstall` act only on what this shell installed. Each launch and uninstall is
  confirmed natively.
- At start and once a day the shell asks `{api}/delivery/mirror/update` about itself. `required` holds back
  installs (`update_required`); `blocked` hides the site behind a native update screen. The page can ask with
  `self_update status` and start one with `self_update start`. Android checks the update is signed by the shell's
  own key; Windows swaps its `.exe` in place and offers a restart.

Android permissions, added only to builds with extensions: `REQUEST_INSTALL_PACKAGES`, `REQUEST_DELETE_PACKAGES`,
and a `<queries>` entry for launcher activities (Android hides installed apps from an app that does not declare what
it needs to see; this is not `QUERY_ALL_PACKAGES`). When the user has not allowed installs from this app, `install`
answers `denied` / `install_permission` and opens that setting.

## Tests

```bat
__ctrl__\native-mirror-installer-ctrl.bat test
```

Compiles and runs `tests/java/InstallerTest.java` against the Android sources (needs a JDK) and
`tests/cpp/installer_test.cpp` against the Windows ones (needs MSVC). Both check, from the same files in
`tests/fixtures/`: Ed25519 against RFC 8032 and 100 seeded keys with tampered signatures, messages and keys (491
cases), the shared vector `install_descriptor_vector.json` end to end, 31 descriptor cases (expiry, platform, paths,
counts, sizes, kinds), and `installer.keys` parsing. `tests/make_cases.py` regenerates the case files.

## What was tested, and how

Against a fake local server (redeem, update and file endpoints signing with the vector's test key), with a test
page driving the channel:

| | Android (API 34 emulator) | Windows 11 |
|---|---|---|
| Channel: `hello`, unknown op, bad requests, 64 KiB, 30 a second, a cross-origin frame | passed | passed |
| Install, confirm and cancel, `installed`, `launch`, `uninstall` | passed (APK) | passed (`exe` and a `depot`) |
| Refusals: bad signature, a host not listed, a wrong SHA-256, a used ticket, a short ticket, a second job | passed | passed |
| Cancel during a 300 MB download | passed, partial file removed | passed |
| Install permission not granted | `denied` / `install_permission`, setting opened | n/a |
| Self-update: `required` holds installs; `start` installs and the new build runs | passed (versionCode 1 to 2) | passed (build 1 to 2, restart) |
| `blocked`: native update screen, update from it | screen shown, its Update starts the update (cancelled there) | passed |
| A placeholder in `keys` | | refused at start, with the reason |

Not tested: a real server, a real CDN, a phone (only the emulator), SmartScreen's own verdict on a downloaded `exe`
(it cannot be clicked through by a script; the cancel path was).
