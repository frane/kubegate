# Changelog

## 0.2.9

- Passkeys now use the vendor app's exact format: a 5-digit decimal number left-padded with zeros to 16 (e.g. "0000000000048213"), not a 16-char alphanumeric string. The module stores the passkey as a number; a non-numeric key is tolerated by some firmware but mangled by others (stored but fails the handshake), which is likely why setup verified on newer modules but not older ones.
- Validate the card's secret code by its checksum before writing anything (mirrors the vendor app's R0.a.e: first+last chars are a two's-complement checksum of the 14 middle bytes). A mistyped or invalid code is now rejected up front instead of writing a wrong key to the module. The setup log records code_valid, so a failed setup report shows whether the entered code was even valid.


## 0.2.8

Provisioning verify now mirrors the vendor app's enrollment exactly.

- The app enrolls with H0 (master + passkey writes) then K0 (the full handshake) on ONE connection, no reconnect. Our verify now does the same: after writing the passkey it subscribes to the status notify and authenticates on the SAME connection, instead of reconnecting first (the reconnect was a wrong guess; it is not what the app does).
- Logs the passkey state immediately after the passkey write (did the key commit?), to pin down stubborn modules.


## 0.2.7

- Command writes are write-without-response again, matching the vendor app. Write-with-response (added in 0.2.3) dropped the link on some BLE proxies (e.g. ESPHome), breaking control on setups that worked before. Regression fixed.
- The provisioning verify now logs the status-notify subscription and captures any raw status-notification frames the module pushes during the handshake, so a failed setup report shows what the module actually responded.


## 0.2.6

Provisioning log now identifies the module variant.

- The setup report reads and logs the model (f1110023) plus the standard Device Information characteristics (model number, firmware, hardware revision, manufacturer). This makes a failed setup report say exactly which KUBE variant/firmware it is, read-only and with no secrets.


## 0.2.5

Provisioning verifies with the full control handshake.

- The post-provision verify was a stripped handshake that skipped subscribing to the status notify before writing the auth token. Control already does it the full way, and so does the vendor app; some firmware requires it, so the stripped verify could report SEC=0 even though the key was stored. Verify now reuses the same connect path control uses.


## 0.2.4

Provisioning now verifies on a fresh connection.

- After writing the new passkey, provision disconnects and reconnects before the auth check. The connection that writes the passkey is not guaranteed to have it active yet, so a same-session check could report SEC=0 even though the key was stored. A fresh connection is also the path control uses, so a pass means control works.


## 0.2.3

All BLE writes are now acknowledged (write-with-response).

- The new-passkey write during provisioning and the command writes were still fire-and-forget; on a weak adapter a dropped write left the module without the key (provision verify failed with SEC=0) or made it silently miss a command. They are acknowledged now, so the stack retries lost packets.


## 0.2.2

More robust Bluetooth handshake on weak links.

- The auth token is now sent as an acknowledged write (write-with-response), so a dropped packet on a marginal link no longer leaves the module without the token and fails authentication with a misleading "wrong passkey".


## 0.2.1

Take-over of an already-paired (SET) module now works too, not just fresh/unset ones.

- provision(): on a SET module the master key is written in the master-authorised form (byte-for-byte like the official app); the passkey state is re-read after the master write before setting the new passkey.
- A module that does not accept the take-over is reported clearly (error_masterkey) instead of a false success.
- Verified end-to-end on hardware: take-over + control with the new passkey.


## 0.2.0

Local BLE only. Cloud removed.

Key Automation hardened their Firebase backend (App Check, hardware-attested), so
third-party cloud access no longer works — and the cloud was slow and unreliable
anyway. Control is now pure local Bluetooth.

- Removed the cloud module and the Firebase account/discovery path.
- vendors: name only (no Firebase project fields).
- CLI: scan / status / actions (no cloud discover).
- provision(): detailed, redacted step logging.
