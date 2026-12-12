# Tyst

### Silent, zero-friction encrypted messaging

Encrypted messaging through your clipboard.

<br>

<img width="269" height="168" src="https://github.com/user-attachments/assets/6cb794a7-8153-4016-b9a2-7c54ef397bde" />
<img width="269" height="163" src="https://github.com/user-attachments/assets/f7830ecb-fc27-4ea5-8dfc-b25250fb549c" />
<br>
<img width="460" height="161" alt="image" src="https://github.com/user-attachments/assets/a33dd0f4-d4af-4263-956f-8d795534cb84" />

<br>

<img width="667" height="280" src="https://github.com/user-attachments/assets/eb12cf2c-d564-4ba0-9914-b7b36b4c8e0a" />

---

### Copy → Encrypt

### Copy encrypted → Decrypt

No buttons. No UI flow. Just copy.

---

## What it does

Tyst encrypts text **before it leaves your system** using your clipboard.

* Copy plaintext → gets encrypted
* Copy encrypted text → gets decrypted
* First contact → send your public key, Tyst asks before adding anyone
* No contact selected → your text is left as it is, with a warning that it is not encrypted
* Everything happens locally

---

## Why

Most platforms store and process your messages.

Tyst makes sure what you send is **not readable plaintext**, even if the platform logs or analyzes it.

---

## Features

* Clipboard-based encryption/decryption
* Zero interaction workflow
* Asks before trusting a new key
* Persistent identity (DPAPI)
* Fingerprint-based peer recognition
* Real-time overlay for decrypted text
* Scrollable peer sidebar with quick switching

---

## How it works

1. Copy text → encrypted
2. Paste/send anywhere
3. Copy it again → decrypted

### Screen mode

Click `Screen: off` in the Tyst window to turn it on. Tyst then finds encrypted messages in the window you are using and shows the decrypted text over them, without copying.

* Uses Windows UI Automation, the interface screen readers use
* No hooks, no injection, no screenshots
* The only input passed on to the app is scrolling, when the mouse is over a label
* Labels use the colors the app reports for the message. No pixels are read
* Only text containing `SHHH#:` is passed to Tyst
* Skips windows that block screen capture
* Decrypted labels are hidden from screenshots and screen sharing

Drag over a label to select text, or double-click to select all of it, then press `Ctrl+C`. It is copied as plain text. `Esc` cancels.

The `Box` slider sets how solid the box around the text is. The text itself always has a solid background.

Text in red was not encrypted. Anything typed before or after a pasted `SHHH#:` block is sent as normal text.

With `Encrypt on Enter` on, you can write in the chat as usual and press Enter or Ctrl+Enter. Tyst encrypts the whole text box, checks that only the encrypted text is in it, and then sends it. If the check fails, nothing is sent. Tyst learns who you are writing to from an encrypted message on screen, and remembers it when you scroll away. If it can't tell, Enter sends nothing and Tyst asks first. A green note above the text box shows who Enter encrypts to. A red note means Enter sends normal text. **Only a green note means Enter encrypts.** The app's own send button always sends normal text.

If you copy text while no contact is selected, Tyst asks whether to encrypt to the person whose messages are on screen.

It needs the app to expose its text to Windows and to show the whole message. Where that doesn't work, copy the message instead.

---

## Dependencies

* libsodium

---

## Setup

1. Install libsodium
2. Link `libsodium.lib`
3. Ensure `sodium.dll` is present
4. Build & run

---

## 🔐 Integrity

| File              | SHA256                                                             |
| ----------------- | ------------------------------------------------------------------ |
| Tyst.exe (v0.1.3) | `E206F8BCC29DE043A724BB214DA7307CE87523480A4260E1FEC5C5DDE9B03AC8` |

```powershell
Get-FileHash .\Tyst.exe -Algorithm SHA256
```

---

## Files

* `identity.bin` → encrypted keypair
* `peers.bin` → known peers and the selected contact (encrypted)
* `settings.txt` → whether Screen and Encrypt on Enter are on, box opacity, and whether the Encrypt on Enter popup has been shown

Do not share your `identity.bin`.

---

## ⚠️ Security

* Encryption: libsodium (`crypto_box`)
* Key exchange: you accept each key (unauthenticated unless you compare codes)

This means:

* Messages are encrypted
* ❌ You cannot verify who you're talking to
* ❌ Vulnerable to MITM attacks

---

## ⚠️ Important

This project is experimental.

Do **not** use Tyst for real or sensitive communication.
It is intended for testing, experimentation, and learning only.

---

## ⚠️ Antivirus Notice

May be flagged due to:

* Clipboard monitoring
* Clipboard modification
* Encryption usage

No networking, persistence, or data exfiltration.

## ⚠️ Antivirus & Anti-Cheat Notice

Tyst may be flagged as suspicious due to:

* Clipboard monitoring (`AddClipboardFormatListener`)
* Reading/writing clipboard contents
* Use of encryption (libsodium)

These behaviors overlap with patterns used by malware, which can trigger false positives.

Tyst does **not**:

* Perform any network communication
* Exfiltrate data
* Install persistence mechanisms
* Inject into or hook other processes

---

### 🎮 Anti-Cheat Warning

Do **not** run Tyst while playing games with anti-cheat systems.

Some anti-cheats may flag or react to:

* Background clipboard monitoring
* Unexpected WinAPI usage patterns

This could result in:

* Game crashes
* Anti-cheat alerts
* Potential bans (depending on the system)

👉 Close Tyst before launching any game with anti-cheat.

---
## 🧾 Source Structure

Tyst is intentionally kept mostly in a single source file.

This is done to:

* Make it easy to quickly review the entire codebase
* Allow fast auditing without jumping between multiple files
* Reduce friction for users verifying that the project is not malicious
* Keep the logic straightforward and easy to follow

While splitting into multiple files would be more typical for larger projects, this design prioritizes **transparency and readability** over strict code organization.


---

## Disclaimer

Prototype software.
Use at your own risk.
