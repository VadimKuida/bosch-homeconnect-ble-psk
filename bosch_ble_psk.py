#!/usr/bin/env python3
"""Recover the local Home Connect PSK from a Bosch/Siemens appliance over BLE.

When an appliance can no longer register in the Home Connect cloud (H9208 /
TLS bad_certificate(42)) the local TLS-PSK interface still works -- but the
PSK is only handed out during the BLE "security setup" (pairing) exchange.

This script performs that exchange itself and prints the PSK.

Requirements:
    pip install bleak cryptography

Usage:
    # 1. Trigger pairing mode on the appliance (button / app "pair").
    # 2. Run this within the 5 minute pairing window:
    python3 bosch_ble_psk.py

Tested on: Bosch SPV6HMX5MR/07 (Home Connect SW 6.4-3.12.1.0).
Protocol is documented in README.md.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from bleak import BleakClient, BleakScanner
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SERVICE_PREFIX = "02a6b001"
# 16 raw bytes of the 0300 service UUID (hex string "02A6B00103004A9E8395633C931E14C7")
INFO = bytes.fromhex("02a6b00103004a9e8395633c931e14c7")


def uuid(ch: str) -> str:
    """Vendor characteristic UUID from its 4 hex digits, e.g. '0307'."""
    return f"02a6b001-{ch.lower()}-4a9e-8395-633c931e14c7"


async def pick_device(address: str | None, name_hint: str | None) -> str:
    if address:
        return address

    print("Scanning for BLE appliances ...")
    found = await BleakScanner.discover(timeout=8.0, return_adv=True)
    candidates = []
    for device, adv in found.values():
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        if any(u.startswith(SERVICE_PREFIX) for u in uuids):
            candidates.append(device)
    if not candidates and name_hint:
        candidates = [
            d for d, _a in found.values()
            if name_hint.lower() in (d.name or "").lower()
        ]
    if not candidates:
        # last resort: any device whose name looks like a Bosch/Siemens model
        candidates = [
            d for d, _a in found.values()
            if (d.name or "").upper().startswith(("SPV", "SMV", "SMS", "SNV", "SX"))
        ]

    if not candidates:
        sys.exit("No Home Connect appliance found. Pass --address (e.g. AA:BB:CC:DD:EE:FF).")

    if len(candidates) > 1:
        print("Found several candidates:")
        for i, d in enumerate(candidates):
            print(f"  [{i}] {d.address}  {d.name}")
        idx = int(input("Pick a device number: "))
        return candidates[idx].address

    dev = candidates[0]
    print(f"Using {dev.address} ({dev.name})")
    return dev.address


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", help="BLE address of the appliance (skips scanning)")
    ap.add_argument("--name", help="name substring for scanning, e.g. SPV6HMX5MR")
    ap.add_argument("--timeout", type=float, default=20.0, help="BLE connect timeout")
    ap.add_argument(
        "--out",
        help="write the result to this JSON file (default: psk.json next to the script)",
    )
    args = ap.parse_args()

    address = await pick_device(args.address, args.name)

    async with BleakClient(address, timeout=args.timeout) as client:
        # Negotiate a larger MTU so the 64-byte 030a write is a single ATT write.
        try:
            await client._backend._acquire_mtu()
        except Exception:
            pass

        state = bytes(await client.read_gatt_char(uuid("010d")))
        print(f"010d (pairing state): {state.hex()}  (02 = pairing window open)")

        ha_pub = bytes(await client.read_gatt_char(uuid("0307")))
        signature = bytes(await client.read_gatt_char(uuid("0308")))
        cert_der = bytes(await client.read_gatt_char(uuid("0301"))) + bytes(
            await client.read_gatt_char(uuid("0302"))
        )
        cert = x509.load_der_x509_certificate(cert_der)

        # Optional sanity check: 0308 is an Ed25519 signature over 0307.
        try:
            cert.public_key().verify(signature, ha_pub)
            print("0308 signature: OK")
        except Exception as exc:  # noqa: BLE001
            print(f"0308 signature check failed (continuing): {exc}")

        # Appliance public key (and our own, and the shared secret below) are
        # byte-reversed by the official app -- see README.
        salt = hashlib.sha1(cert.public_key().public_bytes_raw()).digest()
        priv = X25519PrivateKey.generate()
        client_pub = priv.public_key().public_bytes_raw()
        shared = priv.exchange(X25519PublicKey.from_public_bytes(ha_pub[::-1]))

        session_key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO
        ).derive(shared[::-1])

        rnd = os.urandom(32)
        nonce = os.urandom(16)
        payload = nonce + AESGCM(session_key).encrypt(nonce, rnd, INFO)  # 64 bytes

        status_event = asyncio.Event()
        statuses: list[str] = []

        def on_status(_ch, data: bytearray) -> None:
            statuses.append(bytes(data).hex())
            print(f"030c notify: {bytes(data).hex()}")
            status_event.set()

        await client.start_notify(uuid("030c"), on_status)

        # 0309: client public key -- reversed; 030a: encrypted random; 030e: start
        await client.write_gatt_char(uuid("0309"), client_pub[::-1], response=True)
        await client.write_gatt_char(uuid("030a"), payload, response=True)
        await client.write_gatt_char(uuid("030e"), b"\x01", response=True)

        try:
            await asyncio.wait_for(status_event.wait(), timeout=10)
        except asyncio.TimeoutError:
            pass
        await asyncio.sleep(0.5)

        final = bytes(await client.read_gatt_char(uuid("030c")))
        print(f"030c status: {final.hex()}")
        if final != b"\x03":
            sys.exit(
                "Security setup failed (status != 03).\n"
                "The pairing window is one-shot: restart pairing on the appliance and try again."
            )

        echoed = bytes(await client.read_gatt_char(uuid("030b")))
        if echoed != hashlib.sha256(rnd).digest():
            print("WARNING: 030b does not match SHA256(rnd) -- unexpected")

        # 0405: 64-byte credentials, encrypted with the same session key.
        cred = bytes(await client.read_gatt_char(uuid("0405")))
        plain = AESGCM(session_key).decrypt(cred[:16], cred[16:], INFO)
        psk = plain[:32]

        print()
        print(f"PSK (hex):       {psk.hex()}")
        print(f"PSK (base64url): {base64.urlsafe_b64encode(psk).decode().rstrip('=')}")
        print()
        print("Quick TLS check (from a machine on the same LAN):")
        print(
            f"  openssl s_client -connect <appliance-ip>:443 -psk {psk.hex()} "
            "-psk_identity HCCOM_Local_App -cipher ECDHE-PSK-CHACHA20-POLY1305"
        )

        out_path = Path(args.out) if args.out else Path(__file__).resolve().parent / "psk.json"
        result = {
            "appliance": address,
            "psk_hex": psk.hex(),
            "psk_base64url": base64.urlsafe_b64encode(psk).decode().rstrip("="),
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        out_path.write_text(json.dumps(result, indent=2) + "\n")
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
        print(f"\nSaved to {out_path}")


if __name__ == "__main__":
    asyncio.run(main())
