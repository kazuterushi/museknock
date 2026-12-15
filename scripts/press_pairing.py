# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Community v5 button confirmation for the pinned Linux SDK's Wi-Fi setup flow.

The hello below is adapted from musegadget/pairing.py at e17081a. The SDK's
Linux session fixes confirm_app in both the transcript and the wire response.
Record authentication, expiry, generation checks and provisioning use the SDK.
"""
import enum
import hashlib
import json
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from musegadget.ble_framing import encode_chunks
from musegadget.ble_setup import ProvisionFailed, SetupController
from musegadget.pairing import (
    AUTH_COMMUNITY, BUTTON_CONFIRM_TIMEOUT_S, CLIENT_FINISHED_TIMEOUT_S,
    CONFIRMED_TIMEOUT_S, ERROR_INVALID_HELLO, PAIRING_MODEL, PAIRING_VERSION,
    POLICY_BUTTON, PairingError, PairingSession, PairingState,
    b64url_decode, b64url_encode, build_transcript, derive_session_keys,
)


class PressState(enum.Enum):
    WAIT_PRESS = "wait_press"


class PressPairingSession(PairingSession):
    def device_info(self):
        return {**super().device_info(), "pairing_policy": POLICY_BUTTON}

    def handle_hello(self, message: dict) -> dict:
        """Start a session from ``pairing_client_hello``; returns ``pairing_ready``."""
        version = message.get("version")
        if (
            isinstance(version, bool)
            or not isinstance(version, (int, float))
            or version != PAIRING_VERSION
            or message.get("pairing_auth") != AUTH_COMMUNITY
            or message.get("pairing_policy") != POLICY_BUTTON
        ):
            raise PairingError(ERROR_INVALID_HELLO)

        with self._lock:
            self._reset_locked()
            try:
                mobile_pub = b64url_decode(message.get("mobile_pub"))
                mobile_nonce = b64url_decode(message.get("mobile_nonce"))
                if (
                    len(mobile_pub) != 65
                    or mobile_pub[0] != 0x04
                    or len(mobile_nonce) != 16
                ):
                    raise ValueError("invalid hello key material")
                peer = ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256R1(), mobile_pub,
                )
            except ValueError:
                self._reset_locked()
                raise PairingError(ERROR_INVALID_HELLO) from None

            device_key = self._generate_key()
            device_pub = device_key.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            device_nonce = self._random_bytes(16)
            transcript = build_transcript(
                community=True,
                auth_epoch=0,
                policy=POLICY_BUTTON,
                device_id=self._device_id,
                node_id=self._node_id,
                mac=self._mac,
                firmware_version=self._firmware_version,
                mobile_pub=b64url_encode(mobile_pub),
                device_pub=b64url_encode(device_pub),
                mobile_nonce=b64url_encode(mobile_nonce),
                device_nonce=b64url_encode(device_nonce),
            )
            transcript_hash = hashlib.sha256(transcript.encode()).digest()
            ecdh_secret = device_key.exchange(ec.ECDH(), peer)
            rx_key, tx_key, session_id = derive_session_keys(
                ecdh_secret, mobile_nonce, device_nonce, transcript_hash,
            )

            self._rx = AESGCM(rx_key)
            self._tx = AESGCM(tx_key)
            self._session_id_b64 = b64url_encode(session_id)
            self._rx_counter = 0
            self._tx_counter = 0
            self._state = PairingState.WAIT_CLIENT_FINISHED
            self._deadline = self._clock() + CLIENT_FINISHED_TIMEOUT_S
            return {
                "type": "pairing_ready",
                "version": PAIRING_VERSION,
                "device_id": self._device_id,
                "node_id": self._node_id,
                "mac": self._mac,
                "model": PAIRING_MODEL,
                "firmware_version": self._firmware_version,
                "pairing_auth": AUTH_COMMUNITY,
                "pairing_auth_epoch": 0,
                "pairing_policy": POLICY_BUTTON,
                "device_pub": b64url_encode(device_pub),
                "device_nonce": b64url_encode(device_nonce),
                "transcript_hash": b64url_encode(transcript_hash),
                "session_id": self._session_id_b64,
            }

    def handle_client_finished(self, command):
        with self._lock:
            if (command != {"action": "pairing_client_finished"} or self._expire_locked()
                    or self._state is not PairingState.WAIT_CLIENT_FINISHED or self._rx_counter != 1):
                self._reset_locked()
                return 0
            self._advance_generation_locked()
            self._state = PressState.WAIT_PRESS
            self._deadline = self._clock() + BUTTON_CONFIRM_TIMEOUT_S
            return self._generation

    def press(self, generation):
        with self._lock:
            if (self._expire_locked() or self._state is not PressState.WAIT_PRESS
                    or generation != self._generation):
                return False
            self._state = PairingState.READY
            self._deadline = self._clock() + CONFIRMED_TIMEOUT_S
            return True


@dataclass(frozen=True)
class CompletionFragment:
    data: bytes
    generation: int
    last: bool


class MacSetupController(SetupController):
    @property
    def provisioning(self):
        with self._state_lock:
            return self._provisioning

    def can_send_completion(self, generation):
        return self._pairing.commit_provisioning(generation, lambda: True)

    def send_status(self, status, generation=0):
        if status != "auth_ok":
            return super().send_status(status, generation)
        with self._tx_lock:
            envelope = self._pairing.encrypt_status(status, generation)
            if envelope is None:
                self._transport.disconnect(0)
                return
            payload = json.dumps(envelope, separators=(",", ":")).encode()
            packets = encode_chunks(payload, self._transport.mtu())
            self._transport.send_packets([
                CompletionFragment(packet, generation, index == len(packets) - 1)
                for index, packet in enumerate(packets)
            ])


class PressSetupController(MacSetupController):
    def __init__(self, *, request_press, **kwargs):
        super().__init__(**kwargs)
        self._request_press = request_press

    def device_info(self):
        return {"type": "device_info", "node_id": self._identity.setup_node_id,
                "version": self._version, "build_sha": "", **self._pairing.device_info(),
                "wifi": "none", "mgcommands": 1}

    def _handle_wifi_scan(self):
        self.send_status("error_wifi_unsupported")

    def _handle_provision(self, command):
        if any(command.get(key, "") != "" for key in ("ssid", "password")):
            self.send_status("error_wifi_unsupported")
            return
        # Link Setup v5 permits both Wi-Fi fields to be absent for a token-only
        # gadget. The upstream dispatcher expects strings and starts the worker thread.
        super()._handle_provision({**command, "ssid": "", "password": ""})

    def _run_provision(self, credentials, generation):
        def commit(save):
            return self._pairing.commit_provisioning(generation, save)

        try:
            self._provision(credentials, commit)
            self.send_status("auth_ok", generation)
        except ProvisionFailed as error:
            self.send_status(error.status, generation)
        finally:
            with self._state_lock:
                self._provisioning = False

    def _handle_client_finished(self, command):
        generation = self._pairing.handle_client_finished(command)
        if not generation:
            self._transport.disconnect(0)
            return
        self.send_status("confirm_required", generation)
        self._request_press(generation)

    def approve(self, generation):
        if not self._pairing.press(generation):
            return False
        self.send_status("pairing_confirmed", generation)
        return True
