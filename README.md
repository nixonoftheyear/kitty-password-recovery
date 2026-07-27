# KiTTY Password Recovery

Recover the **plaintext passwords** of your saved [KiTTY](https://www.9bis.net/kitty/) sessions on Windows.

KiTTY (a PuTTY fork) stores each session's auto-login password **encrypted** in the
Windows registry, so you can't just read it back. This tool recovers the plaintext
of sessions **you already own** — handy when you're migrating machines or you simply
forgot a password you saved years ago.

> ⚠️ **Use it only on your own sessions, on a machine you control.** This is a
> convenience/recovery tool, not a hacking tool. See [Legal / responsible use](#legal--responsible-use).

---

## How it works

KiTTY encrypts session passwords with Blowfish + Base64 and an extra XOR layer
(`MASKPASS`), using a key derived from `host + terminal-type + "KiTTY"`. Reimplementing
that decryption is fragile (part of the crypto lib isn't published) — so this tool
**doesn't decrypt anything itself**.

Instead it uses a **built-in debug behaviour of KiTTY**: if a file named
`kitty.password` exists in KiTTY's working directory, KiTTY writes the **decrypted**
password into that file every time a session is loaded (see `DebugGetPassword()` in
KiTTY's `settings.c`).

So for each saved session the script:

1. Creates an empty `kitty.password` file in a temporary working directory.
2. Launches a **fresh** KiTTY instance from that directory.
3. Uses read-only Win32 window messages to select the session in the *Saved Sessions*
   list and click **Load** — KiTTY decrypts the password internally.
4. Reads the decrypted password back from `kitty.password`.
5. Closes that KiTTY instance.

Your saved sessions are **never modified**, and the temporary `kitty.password` file
(which contains plaintext) is deleted at the end.

This approach is **version-proof**: it relies on KiTTY's own decryption, so it keeps
working even if the encryption details change between releases.

---

## Requirements

- **Windows** (PowerShell 5.1 or PowerShell 7+).
- **KiTTY** installed, using the default **registry** storage
  (`HKCU\Software\9bis.com\KiTTY`). Portable/INI mode is not covered.
- Run as the **same Windows user** that saved the sessions (passwords are per-user).

---

## Usage

```powershell
# Recover all saved sessions (auto-detects kitty.exe)
.\Get-KiTTYPasswords.ps1

# Point at a specific KiTTY executable
.\Get-KiTTYPasswords.ps1 -KittyExe "C:\Program Files\KiTTY\kitty-0.76.1.13.exe"

# Only sessions matching a wildcard
.\Get-KiTTYPasswords.ps1 -SessionName "DEV_*"

# Also write the results to a file (plaintext!)
.\Get-KiTTYPasswords.ps1 -OutFile "$env:USERPROFILE\Desktop\kitty-passwords.txt"
```

If PowerShell blocks the script, allow it for the current process only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### Example output

```
Session     Host                 Port User     Password
-------     ----                 ---- ----     --------
DEV_WEB_01  10.0.0.10              22 root      s3cr3t!
DEV_DB_02   db.internal.example    22 appuser   hunter2
```

### Parameters

| Parameter      | Description                                                        |
| -------------- | ------------------------------------------------------------------ |
| `-KittyExe`    | Path to `kitty.exe`. Auto-detected if omitted.                     |
| `-SessionName` | Wildcard filter for session names (default `*`).                   |
| `-OutFile`     | Optional file to save results to (**contains plaintext**).         |
| `-LoadWaitMs`  | Delay after clicking *Load* before reading the file (default 700). |

---

## Back up your sessions first

Before doing anything, it's a good idea to export all your sessions (encrypted
passwords included) so you can restore them later:

```powershell
reg export "HKCU\Software\9bis.com\KiTTY" "$env:USERPROFILE\Desktop\KiTTY_backup.reg"
```

Restore by double-clicking the `.reg` file.

---

## Security notes

- The recovered passwords are **plaintext**. Don't paste them into untrusted places,
  and delete any `-OutFile` output when you're done (or move it into a password manager).
- The temporary `kitty.password` file is created in `%TEMP%` and removed automatically,
  but if the script is interrupted, check `%TEMP%` for a leftover `kitty_pwrec_*` folder.
- This tool proves an important point: **a saved KiTTY password is recoverable by anyone
  who can run code as your Windows user.** Treat saved passwords accordingly; prefer SSH
  keys where possible.

---

## Legal / responsible use

This project is intended solely for recovering **your own** credentials, or credentials
you are explicitly authorized to access, on systems you control. Do not use it to access
accounts or systems without authorization. You are responsible for complying with
applicable laws and policies. The software is provided "as is", without warranty of any
kind (see [LICENSE](LICENSE)).

---

## License

[MIT](LICENSE)
