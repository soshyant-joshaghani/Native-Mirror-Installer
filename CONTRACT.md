# Native-Mirror-Installer: the contract

Three parties meet here, each built separately:

| Party | Where | Knows |
|---|---|---|
| **The page** | the website the mirror shows (for Herogram: `herogram/frontend`, Rust/wasm) | the channel and the ops below |
| **The shell** | a `native-mirror` copy plus this kit in its `extensions/` | the channel, the ops, the two HTTP calls |
| **The server** | the site's API (for Herogram: `herogram/backend`) | the ticket, the descriptor, the update answer |

The kit knows nothing about Herogram. Every name, URL and key it uses comes from `app.json`.

## 1. The channel (parent kit, `native-mirror`)

The page is not trusted: assume it can be hit by XSS or a bad CDN file. So the channel carries only small JSON
requests, never a URL, a path or a token, and the shell decides everything that matters from data it fetched and
checked itself.

**Who may talk:** only the **main frame**, only while it shows **the exact origin** the build was made for
(`app.json` `url`'s origin; scheme, host and port). A frame, a popup or another origin gets nothing and is never
answered. Each platform enforces it with its own primitive:

| Platform | Page to shell | Shell to page | The check |
|---|---|---|---|
| Android | `MirrorBridge.connect()` asks for a port: a `message` event on `window` arrives whose `data` is exactly `native-mirror:port`, with the port in `ports[0]`; then `port.postMessage(text)` | `port.onmessage = e => e.data` | `connect()` makes a fresh `WebView.createWebMessageChannel` and `postWebMessage`s one end to the main frame with `targetOrigin` the build's exact origin; the port is the only way in, and a frame calling `connect()` only gives the main frame a new port |
| Windows | `window.chrome.webview.postMessage(text)` | `PostWebMessageAsString`: `window.chrome.webview.addEventListener('message', e => e.data)` | `WebMessageReceived` of the top-level `CoreWebView2` only, `args.Source()` origin equals the build's |
| Linux | `webkit.messageHandlers.nativeMirror.postMessage(text)` | `webkit_web_view_evaluate_javascript` calling `window.__nativeMirror.receive(text)` | the view's current URI origin equals the build's. WebKitGTK gives the handler to every frame and cannot say which one sent a message, so **a Linux build carries no extensions**: its channel answers `hello` only |
| macOS, iOS | `webkit.messageHandlers.nativeMirror.postMessage(text)` | `evaluateJavaScript` calling `window.__nativeMirror.receive(text)` | `message.frameInfo.isMainFrame` and `message.frameInfo.securityOrigin` equal the build's |

The page uses one shape on every platform: it sends a JSON **text**, and receives JSON texts. A message over
64 KiB is dropped unread. At most 30 requests a second are served; the rest are answered `busy`.

### Envelopes

```json
{"id": 7, "op": "hello", "args": {}}
{"id": 7, "ok": true, "data": {}}
{"id": 7, "ok": false, "error": {"code": "unknown_op", "message": "..."}}
{"event": "install.progress", "data": {}}
```

`id` is the page's number (1 to 2^31), echoed. `op` is `[a-z_.]{1,48}`. Error codes are fixed strings:
`bad_request`, `unknown_op`, `busy`, `denied` (the user said no), `unavailable` (this build cannot),
`failed` (with `message`), `update_required` (the shell is too old for this op).

### `hello`, answered by the parent kit itself

```json
{"kit": "1.4.0", "protocol": 1, "app": "1.2.0", "build": 12, "store": "direct", "platform": "android",
 "abilities": ["install", "uninstall", "launch", "self_update"], "abis": ["arm64-v8a", "armeabi-v7a"]}
```

`protocol` is the channel's version. `abilities` is the union of what the extensions installed in this build offer;
the parent kit alone offers none. **The page shows an install button only when `abilities` has `install`**: never
from the user agent, which anyone can set.

### Extensions (the hook)

A copy may put code in `extensions/` (per platform: `extensions/android/java/...`, `extensions/windows/*.cpp`, ...).
`update` never reads or writes that folder. An extension registers ops and abilities; the parent kit routes an
envelope to the extension that registered its `op`, and an unknown `op` gets `unknown_op`. Extensions are compiled
in only for a store whose `stores.json` entry says `"extensions": true`; every other build's `abilities` is empty.
The manifest keys are in the parent kit's `__docs__/design.md`.

## 2. The installer ops (this kit)

| op | args | data |
|---|---|---|
| `installed` | none | `[{"app": "<product id>", "version": "1.0.3", "package": "com.x.y"}]`: what this shell installed and is still there. `package` is `null` on desktop |
| `install` | `{"ticket": "<text>"}` | `{"job": "<id>"}` at once; then events, then `install.done` |
| `cancel` | `{"job": "<id>"}` | `{}` |
| `uninstall` | `{"app": "<product id>"}` | `{}` after the system's own confirmation |
| `launch` | `{"app": "<product id>"}` | `{}` |
| `self_update` | `{"action": "status"}` or `{"action": "start"}` | status: `{"state": "ok" \| "available" \| "required" \| "blocked", "version": "1.3.0"}`; start: `{"job": "<id>"}` and the same events as `install` |

Events: `install.progress` `{"job","done_bytes","total_bytes"}`, `install.state` `{"job","state"}` with state
`confirming`, `downloading`, `verifying`, `installing`, then `install.done` `{"job","ok"}`, or with `ok: false`
`{"job","ok","error": {"code","message"}}`, `code` one of the channel's: `denied` when the user said no (the
shell's question or the system's), `failed` with the reason otherwise (`cancelled` after `cancel`, a refused
descriptor, a bad download).

One job at a time: `install` or `self_update start` while a job runs answers `failed`. While the shell's own
update is `required` or `blocked`, `install` answers `update_required`. On Android, when the user has not allowed
this app to install apps, `install` and `self_update start` answer `denied` with message `install_permission` and
open that setting for the app; the page can ask again once the user is back.

**Every install, uninstall and launch is confirmed natively.** The name and publisher shown come from the signed
descriptor, never from the page. Android: its own installer dialog. Windows: a task dialog.

## 3. The two HTTP calls the shell makes (server side)

The shell never holds the user's login token. The page, signed in, gets a ticket; the shell redeems it.

### Ticket (the page, signed in)

`POST {api}/delivery/builds/{build_id}/ticket` -> `{"ticket": "<43 chars base64url>", "expires_in": 60}`.
Only for a build the user may download (the same rule as `/delivery/builds/{id}/url`). Single use, 60 seconds.

### Redeem (the shell, no login)

`POST {api}/delivery/tickets/redeem` with `{"ticket": "...", "platform": "android", "abis": ["arm64-v8a"]}` ->

```json
{"descriptor": "<text below>", "kid": "i1", "signature": "<base64 ed25519 over the descriptor's UTF-8 bytes>",
 "urls": {"<sha256>": "https://cdn.../presigned"}}
```

A ticket used, expired or unknown answers `404`. The descriptor (lines, `\n`, no trailing spaces):

```text
native-mirror-install-v1
<ticket id: the first 16 chars of the ticket's SHA-256, hex>
<expires: unix seconds>
<app: product id>
<name>
<publisher>
<platform>
<arch>
<version>
<kind: apk | exe | depot>
<package: Android package name, or - when not known>
<signer: Android signing certificate SHA-256, lowercase hex, or - when not known>
<entry: the file to launch on desktop, or ->
<file count>
<path>\t<size>\t<sha256>        one line per file, sorted by path
```

The shell refuses the descriptor unless: the signature verifies with a key in `app.json` `installer.keys`
(`kid:base64`), the tag is `native-mirror-install-v1`, `expires` is in the future, `platform` is its own, every
path is relative with no `..`, no drive, no backslash, no leading `/`, and every URL's host is in
`installer.download_hosts`. It then downloads each file, checks size and SHA-256, and installs. The SHA-256
already pins the exact file. On Android the shell reads the package name from the downloaded APK itself
(`getPackageArchiveInfo`) and records it; when the descriptor names a `package` or a `signer`, the APK must match
them. A self-update must be signed by the shell's own certificate, which Android enforces too.

Android does not let an app see the packages it installed unless it says which it may see. The extension declares
a `<queries>` intent for launcher activities (not `QUERY_ALL_PACKAGES`), so `installed`, `launch` and `uninstall`
see every installed app that has an icon. It declares `REQUEST_INSTALL_PACKAGES` and `REQUEST_DELETE_PACKAGES`,
and only builds with extensions carry them.

Desktop installs go to a per-user folder (`%LOCALAPPDATA%\<app.json id>\apps\<app>`), never need admin, and get
Mark-of-the-Web on executables so the OS still checks them (not the shell's own update: its key vouched for it, and a
mark would make Windows ask about the shell at every start). The shell's own update replaces its `.exe` in place
(the old one is renamed `.exe.old` and removed at the next start) and offers to restart. A `zip` build is not installable by the shell: the
server publishes it as `depot` (loose files) instead.

The test vector `tests/fixtures/install_descriptor_vector.json` (a public test key, `kid` `test`) is the reference
for the exact bytes: every signer and every verifier must reproduce it.

### Self-update (the shell, no login)

`GET {api}/delivery/mirror/update?store=<store>&platform=<platform>&build=<build number>` -> (`store` is the
build's store id from `stores.json`, the one `hello` reports; `build` is `app.json` `version_code`)
`{"state": "ok" | "available" | "required" | "blocked", "version": "1.3.0", "redeem": {...}}`

`redeem` is the same object as a redeemed ticket's answer, for the shell's own newest release (`app` is the
`installer.self_app` id of `app.json`). `required` holds back the installer ops (`update_required`) but the site
still browses; `blocked` is the kill switch for a vulnerable build and shows only the update screen. The shell asks
at start and once a day; the page asks the shell (`self_update status`). Android checks that the new APK's signer
is the shell's own.

## 4. `app.json`, the installer's part

```json
"installer": {
  "api": "https://api.herogram.ir/api/v1",
  "keys": "i20261219:BASE64PUBLICKEY",
  "download_hosts": ["minio.herogram.ir"],
  "self_app": "herogram"
}
```

`keys` is one or more `kid:base64` Ed25519 public keys, comma or space separated; a shell refuses to start when an
entry is not one, so a placeholder cannot ship. `self_app` may be left out: then `self_update` answers
`unavailable`. The block usually sits in the `app` of the `stores.json` entries that say `"extensions": true`, so
only those builds carry the installer; store builds have neither.
