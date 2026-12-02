# Selective-profile-artifact-harvester-verifier-restorer
Selective profile artifact harvester, verifier &amp; restorer. Extracts and restores Call of Duty configs/keybinds, game saves, Steam userdata, screenshots, OBS scenes/profiles, NVIDIA/3DMark configs, and Gemini configs with streaming SHA-256 integrity generation and fail-closed verification.
```
usage: harvester.py [-h] [--dest DEST | --verify ARCHIVE_DIR | --restore ARCHIVE_DIR] [--source SOURCE] [--target-user TARGET_USER] [--steam-root STEAM_ROOT] [--only ONLY]
                     [--overwrite] [--skip-verify] [--include-binaries] [--dry-run]

Harvest, SHA-256 verify, and restore Windows game saves, keybinds, OBS, NVIDIA/3DMark, screenshots, and IDE configs.

```
options:
  -h, --help            show this help message and exit
  --dest DEST           HARVEST mode: destination folder on backup drive (e.g. E:\Staged).
  --verify ARCHIVE_DIR  VERIFY mode: read-only SHA-256 audit of a Profile_Harvest_<timestamp> folder.
  --restore ARCHIVE_DIR
                        RESTORE mode: path to a Profile_Harvest_<timestamp> folder to restore from.
  --source SOURCE       HARVEST mode: source Windows user folder (defaults to current %USERPROFILE%).
  --target-user TARGET_USER
                        RESTORE mode: target Windows user folder (defaults to current %USERPROFILE%).
  --steam-root STEAM_ROOT
                        Optional custom Steam install path (e.g. D:\Steam) if not in Program Files (x86).
  --only ONLY           Optional substring filter (e.g. 'Call_of_Duty', 'OBS', 'Steam', 'Dev_Tools').
  --overwrite           RESTORE mode: overwrite existing destination files (default preserves existing files).
  --skip-verify         RESTORE mode: bypass SHA-256 verification (for manually edited or legacy v1/v2 archives).
  --include-binaries    Allow executable/DLL/script extensions (.exe, .dll, .ps1, .bat, etc.) during copy.
  --dry-run             Preview all mapped paths without copying or modifying any files.
