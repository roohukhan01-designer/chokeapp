# AirLink 3

Share files and text between phones and computers over Wi-Fi. No internet, no cloud, no install on the computer.

## Build the APK (from your phone)

1. Create a new GitHub repository and upload **everything** from this ZIP. Make sure the hidden `.github` folder is included.
2. Open the repository, tap **Actions**, then **Build AirLink APK**.
3. Tap **Run workflow**, choose `both` (or `debug` / `release`), tap **Run workflow**.
4. Wait for the green tick (about 6-10 minutes). Open the finished run and download **AirLink-apk** from **Artifacts**.
5. Unzip it. You get `AirLink-debug.apk`, `AirLink-release.apk` and `SHA256SUMS.txt`. Install the APK.

If the first step "Test the sharing engine" fails, the build stops on purpose. Do not ignore it.

## Update note

AirLink 3 uses a new, safer login. Phones running AirLink 2 / v5 cannot connect to it. Update both phones.
The release APK is signed with a one-time key unless you add signing secrets, so Android may ask you to uninstall an older AirLink first.

### Optional: keep one signing key forever

Create a keystore once (on any computer: `keytool -genkeypair -keystore airlink.jks -alias airlink -keyalg RSA -keysize 3072 -validity 10000`),
then in the repo go to **Settings, Secrets and variables, Actions** and add: `KEYSTORE_BASE64` (the file as base64), `KEYSTORE_PASSWORD`, `KEY_ALIAS`, and optionally `KEY_PASSWORD`.
Never upload the keystore file into the repository.

## Using it

- **Phone to computer:** tap Start sharing, open the address on the computer, enter the code, tap Allow on the phone.
- **Phone to phone:** start sharing on one phone, tap Find phones on the other.
- **Text and links:** use the Clipboard tab.

## What is new in 3.0

Security
- The 6-digit code is never sent over Wi-Fi. Devices prove they know it, and every proof works once.
- Logins are tied to the device's IP address and expire (1 / 4 / 12 / 24 hours, your choice) and when unused.
- Wrong codes lock a device out for longer each time (1, 2, 4, 8 minutes, up to 15).
- The PC page can only talk to the phone it came from (Content-Security-Policy, frame and referrer protection).
- Requests addressed by a name instead of an IP are refused (protects against DNS-rebinding tricks).
- The code is no longer kept in the browser. The app no longer allows data backups.
- Program files (.apk, .exe, .bat, .js, ...) are flagged in red on both sides.
- New Security check screen in the app.

Design and features
- New bottom tab bar: Home, Files, Clipboard, Activity.
- Glass cards, animated aurora background, five accent colours, Light / Dark / AMOLED.
- Colour-coded file icons, searchable activity, live transfer badge.
- Signed release APK build, version numbers, checksums.

## Honest limits

- **Traffic is not encrypted.** Files cross Wi-Fi as ordinary data, with integrity checks but no encryption. Use your own hotspot or a network you trust, not public Wi-Fi. Adding TLS is the next big step.
- A 6-digit code is short by design. The approval prompt, lockouts and one-time proofs protect it. Keep "Ask before connecting" on.

## Project files

| File | Purpose |
|---|---|
| `index.html` | The phone app screen |
| `pc.html` | The page the computer opens |
| `LanServer.java`, `LanClient.java`, `Beacon.java` | Sharing engine (tested without Android) |
| `LanSharePlugin.java`, `ShareService.java`, `MainActivity.java` | Android glue |
| `AirTest.java` | 49 automatic checks run by the workflow |
| `patch_manifest.py` | Adds permissions and security settings to the Android manifest |
| `.github/workflows/build-apk.yml` | The build |
