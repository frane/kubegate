# Changelog

## 0.2.0

Local BLE only. Cloud removed.

Key Automation hardened their Firebase backend (App Check, hardware-attested), so
third-party cloud access no longer works — and the cloud was slow and unreliable
anyway. Control is now pure local Bluetooth.

- Removed the cloud module and the Firebase account/discovery path.
- vendors: name only (no Firebase project fields).
- CLI: scan / status / actions (no cloud discover).
- provision(): detailed, redacted step logging.
