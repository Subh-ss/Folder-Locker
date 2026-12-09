# S-Locker for Android (`android` branch)

A lightweight, lag-free native Android **Kotlin APK** combining a **Google Files-style interface**, **ZArchiver-style archive & file management**, and **S-Locker** `FLCKV1` (`Argon2id` + `AES-256-GCM`) folder/file encryption—made for the general public with no terminal required.

> **Cross-platform compatible:** `.locked` vaults created on **Ubuntu (`main`)** or **Windows (`windows`)** unlock in the S-Locker Android app, and vaults locked on Android unlock on Ubuntu and Windows.

## Features

- **Google Files-Style Material 3 UI:** Clean search bar, filter chips (`All`, `Locked`, `Archives`, `Folders`), sort menu (`Name`, `Size`, `Date`), and zero-lag `RecyclerView` listing.
- **Bottom-Right Padlock Badge:** Every `.locked` vault displays a clean bottom-right padlock badge on its icon.
- **S-Locker Vault Encryption (`FLCKV1`):** Lock folders or individual files of any type (`.ppt`, `.docx`, `.pdf`, `.img`, `.jpg`, `.jpeg`, `.exe`, videos) with `Argon2id` + chunked streaming `AES-256-GCM`.
- **Temporary Access with Auto Re-Lock:** Tapping a `.locked` folder opens it after password verification and **automatically saves edits & re-locks** when you navigate back out of the folder (or return from viewing an individual locked file).
- **ZArchiver-Style Tools:** Create `.zip` archives, inspect/browse `.zip` / `.tar` / `.tar.gz` contents, extract archives, copy, cut/move, rename, delete, and create folders.
- **Storage Access Framework (SAF) + All Files Access:** Supports `MANAGE_EXTERNAL_STORAGE` for regular storage and SAF (`Browse Folder`) for SD cards, USB OTG pen drives, and OS-permitted app subfolders. *(Note: On Android 14+ after recent security updates, Android's system folder picker restricts direct access to root `Android/data` and `Android/obb` for all non-system apps without Shizuku/root.)*

## How to Install on Android

### Option 1: Build APK in Android Studio (Easiest for Non-Terminal Users)
1. Open **Android Studio** -> **Project from Version Control** -> paste `https://github.com/Subh-ss/S-Locker.git` and switch to the **`android`** branch.
2. Wait for Gradle sync to finish, then click **Build -> Build Bundle(s) / APK(s) -> Build APK(s)**.
3. Copy `app/build/outputs/apk/debug/app-debug.apk` to your Android phone (or plug in via USB and click **Run**) and tap it to install.
4. Open **S-Locker** and tap **Allow All Files Access** when prompted so you can browse and lock folders directly.

*(Tip: If you want GitHub to build `.apk` files automatically in the **Actions** tab whenever you push, add an Android Gradle workflow in GitHub -> **Actions** or enable **Workflows: Read and write** on your GitHub token.)*

### Option 2: Command Line (Gradle + ADB)
```bash
# Clone the android branch, build the debug APK, and install over USB (ADB)
git clone -b android https://github.com/Subh-ss/S-Locker.git
cd S-Locker
gradle assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
cd ..
```

## Updating an Existing Build

```bash
cd S-Locker && git pull origin android && gradle assembleDebug && adb install -r app/build/outputs/apk/debug/app-debug.apk && cd ..
```

## Uninstallation

> **Important:** Unlock any `.locked` folders you still need inside **S-Locker** before uninstalling.

- **On Android phone:** Long-press the **S-Locker** app icon -> **App info** -> **Uninstall** (or `adb uninstall com.slocker.app`).
- **On PC (if you cloned the source):**
  ```bash
  rm -rf S-Locker
  ```

## License

MIT
