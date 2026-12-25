# v2rayNG Convert

An LSPosed (Xposed) module for [v2rayNG](https://github.com/2dust/v2rayNG) that converts custom Xray JSON profiles from a subscription into regular, typed v2rayNG profiles.

When used with LSPosed, the module works entirely through runtime hooks and does not modify or repackage the v2rayNG APK. For devices without root or LSPosed, GitHub Actions also builds NPatch-integrated patched v2rayNG APKs with this module embedded.

## Why

Some subscription servers return full Xray JSON configurations. v2rayNG imports each such configuration as one custom profile, so multiple proxy outbounds inside the same JSON cannot be selected or edited as normal profiles.

This module adds a menu action to the v2rayNG profile screen that converts those custom Xray JSON configurations into regular profiles such as VLESS, VMess, Trojan, Shadowsocks, WireGuard, Hysteria2 and others that v2rayNG already supports.

The idea comes from [2dust/v2rayNG#6684](https://github.com/2dust/v2rayNG/issues/6684).

## Features

- Adds **Convert custom Xray profiles** to the profile page overflow menu, right after **Update subscription (More)**.
- Converts custom Xray JSON profiles of the currently selected subscription.
- Creates or updates a group named `<Subscription name> (Xray)`.
- Repeated conversion updates the existing generated group instead of creating duplicates.
- Uses the raw JSON already stored by v2rayNG; no additional network requests are made.
- If a JSON configuration contains multiple proxy outbounds, each outbound becomes a separate profile.
- Outbound tags are appended to profile names as `Profile name [tag]`; if a tag is missing, `Profile name [#N]` is used.
- Service outbounds such as `freedom`, `blackhole`, `dns`, `loopback`, `direct` and `block` are skipped.
- Original custom profiles are left untouched.
- Supports LSPosed hot reload: module updates can replace hooks in a running v2rayNG process without restarting it.
- All UI strings are localized for the languages supported by v2rayNG.

### Supported outbound protocols

- VLESS
- VMess
- Trojan
- Shadowsocks (including Shadowsocks 2022 methods)
- SOCKS (including `socks5` alias)
- HTTP
- WireGuard
- Hysteria2 (`hysteria`, `hysteria2`, `hy2`)
- MASQUE

### Supported transports and stream options

- TCP (including HTTP header obfuscation)
- KCP
- WebSocket
- HTTPUpgrade
- XHTTP
- HTTP/2
- gRPC
- XDRIVE
- Hysteria
- MASQUE
- TLS and REALITY
- Mux / multiplex settings
- Final mask (`finalmask` / `finalMask`)

Both the standard nested Xray outbound layout (`vnext`, `servers`, `users`, `peers`) and the flattened layout used by v2rayNG are supported.

## Requirements

- Android 7.0 or newer (`minSdk 24`)
- LSPosed with modern libxposed API support (module minimum API 101, target API 102)
- v2rayNG 2.4.9 (`com.v2ray.ang` or `com.v2ray.ang.fdroid`)

## Installation

1. Download or build `v2rayNG-convert.apk`.
2. Install it on the Android device.
3. Open LSPosed and enable **v2rayNG Convert**.
4. Make sure the module scope includes the installed v2rayNG package:
   - `com.v2ray.ang` for the Play Store build
   - `com.v2ray.ang.fdroid` for the F-Droid build
5. Force-stop and reopen v2rayNG.

The module intentionally has no activities or launcher icon. When installed as a module, it is managed through LSPosed.

### No root / LSPosed (NPatch integrated APK)

If root or LSPosed is not available, download a patched APK produced by the GitHub Actions workflow:

1. Open the latest successful **Build** workflow run and download one of the patched APK artifacts:
   - `v2rayNG_2.4.9_arm64-v8a-npatch.apk`
   - `v2rayNG_2.4.9_universal-npatch.apk`
2. Before uninstalling the existing v2rayNG (required if it was signed with a different key), back up your profiles using the corresponding functions in v2rayNG's **Backup & Restore** section, then restore them in the patched APK after installation.
3. Install and open the patched APK. The module is already embedded, so neither LSPosed nor NPatch Manager is required.

The workflow downloads the official non-F-Droid `arm64-v8a` and `universal` v2rayNG APKs for the configured `V2RAYNG_TAG` from the `2dust/v2rayNG` releases and embeds this module with NPatch integrated mode (`--embed`). The v2rayNG version used for patching is set by `V2RAYNG_TAG` in `.github/workflows/build.yml`.

NPatch integrated builds require Android 9 or newer and a supported ABI (`arm64-v8a` or `x86_64`). Hot reload is an LSPosed-only feature and is not available in integrated APKs; module or v2rayNG updates require a newly patched APK.

## Usage

1. Open v2rayNG and select the subscription group you want to convert.
2. Open the profile page overflow menu.
3. Tap **Convert custom Xray profiles**.
4. A group named `<Subscription name> (Xray)` appears with the converted profiles.

Run the action again after a subscription update to refresh the generated group.

## Behaviour and limitations

- Supported conversions cover the common fields of regular v2rayNG profiles: endpoint, credentials, transport, TLS/REALITY, mux and final mask.
- Outbounds with unsupported protocols or transports are skipped. This currently includes Hysteria v1, TUIC and QUIC transport.
- Outbounds with multiple servers, multiple users or multiple WireGuard peers are skipped because a regular v2rayNG profile can represent only one endpoint/user/peer.
- Some fields that cannot be represented in a regular profile (for example custom WebSocket headers or custom TLS certificates) are omitted; the conversion reports warnings/skipped counts in a toast.
- The module is tied to v2rayNG 2.4.9 class and Compose UI hook points. A future v2rayNG update may require corresponding module updates.
- This project is not affiliated with the v2rayNG, Xray-core, LSPosed or NPatch projects.

## Building

Requirements for building:

- JDK 25
- Android SDK platform 37.1 and build-tools 37.0.0
- Gradle 9.9.4 (included via the Gradle wrapper)
- Android Gradle Plugin 9.5.3 and Kotlin 2.5.0

Create `local.properties` (or set `ANDROID_HOME`) with your Android SDK path:

```properties
sdk.dir=/path/to/android-sdk
```

Build the debug APK:

```sh
./gradlew :app:assembleDebug
```

The APK is written to:

```text
app/build/outputs/apk/debug/v2rayNG-convert.apk
```

Run unit tests:

```sh
./gradlew :app:testDebugUnitTest
```

## Project layout

```text
build.gradle.kts
settings.gradle.kts
gradle.properties
gradlew
app/src/main/java/com/bghorizon/v2rayngconvert/
  V2rayNgConvertModule.kt   LSPosed entry point and runtime hooks
  XrayConfigConverter.kt    Pure Xray JSON to profile draft converter
  CustomXrayConversion.kt   Conversion workflow and generated-group storage
  TargetBridge.kt           Reflection bridge to v2rayNG and module resources

app/src/main/res/values*/   Localized module strings
app/src/test/...            Unit tests for the converter
```

### How it works

1. The module hooks the v2rayNG main screen, its overflow menu and the string resource used for the new menu item.
2. When the action is tapped, it reads the selected subscription's profiles through `MmkvManager`.
3. For every `CUSTOM` / `CUSTOM_OUTBOUND` profile it parses the stored raw JSON and converts supported outbounds into regular `ProfileItem` objects.
4. Converted profiles are saved into the `<Subscription name> (Xray)` group using a deterministic group ID so repeated runs update the same group.

## License

This project is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE).
