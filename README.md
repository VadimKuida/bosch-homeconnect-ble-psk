# Bosch Home Connect — BLE pairing → local PSK

A small tool and protocol notes to recover the **local TLS-PSK key** of a
Bosch/Siemens Home Connect appliance over BLE, without the cloud.

Useful when the appliance can no longer register in Home Connect (`H9208`,
TLS `bad_certificate(42)`) but you still want local control (for example with
[hcpy](https://github.com/hcpy2-0/hcpy) or the Home Assistant
`homeconnect_ws` integration).

## Why

Some appliance certificate chains reference the OCSP responder
`pki-ocsp15.home-connect.com`, which currently returns `NXDOMAIN`. The cloud
gateway validates the client certificate fail-closed and rejects the
appliance with `bad_certificate(42)` — see
[hcpy#278](https://github.com/hcpy2-0/hcpy/issues/278).

The local interface (`wss://<appliance>:443/homeconnect`, TLS-PSK, identity
`HCCOM_Local_App`) keeps working. Its PSK is only handed out during the BLE
"security setup" (pairing) exchange — which is what this script does.

## Before you start

- **Python 3.10+** and BLE on the machine you run it from
  (`pip install bleak cryptography`; on Linux usually needs BlueZ, already
  present on a Raspberry Pi).
- Stand **next to the appliance** (BLE range is a few metres) and make sure
  nothing else is connected to it over BLE.
- **Put the appliance into pairing mode** — start "pair new appliance" from
  the panel (Home Connect button / pairing) — the appliance opens a pairing
  window of ~5 minutes (`010d = 02`).
- You do **not** need a Home Connect account or internet for this.
- The window is **one shot**: if the script fails, `010d` becomes `05` and
  you have to reopen pairing on the appliance before retrying.

## Usage

```bash
pip install bleak cryptography

# 1. Put the appliance into pairing mode (panel button / app "pair").
# 2. Within the pairing window (~5 min), from a machine with BLE nearby:
python3 bosch_ble_psk.py
# or pick the device manually:
python3 bosch_ble_psk.py --address AA:BB:CC:DD:EE:FF
```

Output:

```
PSK (hex):       <32-byte hex>
PSK (base64url): <43-char base64url, no padding>
```

Test the local interface:

```bash
openssl s_client -connect <appliance-ip>:443 \
  -psk <psk-hex> -psk_identity HCCOM_Local_App \
  -cipher ECDHE-PSK-CHACHA20-POLY1305
# -> CONNECTION ESTABLISHED, server answers HTTP/1.1 426 Upgrade Required
```

The same PSK can be used as `psk` in Home Assistant's `homeconnect_ws`
config entry (base64url, no padding).

The script also writes the result to `psk.json` next to itself (or wherever
`--out` points): `psk_hex`, `psk_base64url`, appliance address and timestamp.

## Where to use the PSK

* **Home Assistant `homeconnect_ws`** integration — field `psk` of the config
  entry (the base64url value, 43 chars, no padding). After changing it, reload
  the config entry (or restart HA) so the integration reconnects.
* **hcpy** — `devices.json`: the field name is `"key"`, not `"psk"`:
  `{"host": "<appliance-ip>", "key": "<base64url>"}` (same value as above).
  (Thanks to @Dezmont51 for verifying this on a real device.)
* **Manual TLS check** (hex, not base64):
  `openssl s_client -connect <appliance-ip>:443 -psk <hex> -psk_identity HCCOM_Local_App -cipher ECDHE-PSK-CHACHA20-POLY1305`
  — a working interface answers `HTTP/1.1 426 Upgrade Required`.

The PSK is per-appliance and **changes after a factory reset** of the appliance
— then re-run the script.

## What the script does

1. Scans BLE for an appliance advertising the vendor service `02a6b001-…`
   (or uses `--address` directly) and connects; negotiates a larger ATT MTU.
2. Reads `010d` (pairing state; `02` = pairing window open).
3. Reads `0307` (ephemeral X25519 public key), `0308` (Ed25519 signature) and
   the certificate (`0301` + `0302`); verifies the signature.
4. Derives the session key:
   `salt = SHA1(raw 32-byte public key of the certificate)`,
   `shared = X25519(client_priv, 0307 reversed)`,
   `session_key = HKDF-SHA256(shared reversed, salt, info = 16-byte UUID)`.
5. Generates 32-byte `rnd`, encrypts it:
   `030a = nonce(16) || AES-256-GCM(session_key, nonce, rnd, aad=UUID)`.
6. Subscribes to `030c`, writes `0309` (our public key, reversed), `030a`
   and `030e = 01`.
7. Waits for `030c = 03`, checks `030b == SHA256(rnd)`.
8. Reads `0405` (64 B), decrypts it with the same session key and takes the
   first 32 bytes as the **PSK**.
9. Prints PSK hex + base64url and saves `psk.json` (`--out` to override).

## Protocol (service `02a6b001-0300-…`)

Characteristics (vendor UUID `02a6b001-XXXX-4a9e-8395-633c931e14c7`):

| char | dir | meaning |
|---|---|---|
| `010d` | notify | pairing state (`02` = window open, `03` = paired, `05` = failed) |
| `0307` | read | appliance ephemeral **X25519** public key (32 B) |
| `0308` | read | Ed25519 signature over `0307` (64 B) |
| `0301`+`0302` | read | appliance certificate (DER, split over two reads) → static public key |
| `0309` | write | client ephemeral X25519 public key (32 B) |
| `030a` | write | encrypted 32-byte random (64 B) |
| `030b` | read | decrypted random = `SHA256(rnd)`, written by the appliance |
| `030c` | notify | `01` processing → `03` ok / `02` fail |
| `030e` | write | `01` = start |
| `0405` | read | 64-byte credentials (nonce‖AES-GCM ciphertext‖tag) |

### The important part: byte order

The official app **reverses** every 32-byte key value:

1. `ha_pub = 0307[::-1]` — reversed before use as X25519 public key
2. `client_pub` is reversed before writing to `0309`
3. `shared = X25519(client_priv, ha_pub)` is reversed before HKDF

### Key derivation

```
salt = SHA1( raw 32-byte public key from the appliance certificate )   # 20 B
info = 02a6b00103004a9e8395633c931e14c7                                 # 16 raw bytes
ikm  = shared[::-1]
key  = HKDF-SHA256(ikm, salt=salt, info=info, length=32)
```

### Exchange

```
rnd    = 32 random bytes
nonce  = 16 random bytes
030a   = nonce || AES-256-GCM(key, nonce, rnd, aad=info)   # 64 bytes
```

write `0309 = client_pub[::-1]`, write `030a`, subscribe `030c`, write
`030e = 01`; expect `030c = 03` and `030b == SHA256(rnd)`.

Then read `0405` (64 B) and decrypt with the same key:

```
plaintext = AES-256-GCM.decrypt(key, nonce=0405[:16], ct=0405[16:], aad=info)
psk       = plaintext[:32]
```

### Notes

* The pairing window is **one shot**: after a failed attempt the appliance
  sets `010d = 05` and a new attempt requires restarting pairing on the
  appliance.
* Negotiate a larger ATT MTU (this script calls `_acquire_mtu()`), otherwise
  the 64-byte `030a` write is split into long-write chunks.
* Tested on Bosch SPV6HMX5MR/07, Home Connect SW 6.4-3.12.1.0.

## License

MIT (see LICENSE).
