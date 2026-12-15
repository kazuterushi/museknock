"""macOS-only tests for the adapter between CoreBluetooth, the SDK and the Worker."""
import contextlib
import io
import json
import runpy
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from musegadget.pairing import PairingState, b64url_decode, record_aad, record_nonce

scripts = Path(__file__).resolve().parents[1] / "scripts"
with patch.object(sys, "path", [str(scripts), *sys.path]):
    module = runpy.run_path(str(scripts / "pair-mac.py"))
Radio, CB = module["Radio"], module["CB"]


def phone(name):
    return SimpleNamespace(identifier=lambda: name, maximumUpdateValueLength=lambda: 185)


class MacPairingTest(unittest.TestCase):
    def setUp(self):
        self.radio = Radio.alloc().init()
        self.radio.configure("homelink-000001", "fixture-sdk")
        self.radio.rx = SimpleNamespace(UUID=lambda: "rx")
        self.radio.tx = SimpleNamespace(UUID=lambda: "tx")
        self.radio.verify_char = SimpleNamespace(UUID=lambda: "verify")
        self.status = []
        self.manager = SimpleNamespace(isAdvertising=lambda: True, respondToRequest_withResult_=lambda _, s: self.status.append(s))
        self.phone = phone("selected phone")
        self.other = phone("other phone")
        self.bond = SimpleNamespace(isPaired=lambda: True, peripheral=lambda: self.phone)
        self.phone_address = "02:00:00:00:00:01"
        self.enterContext(patch.dict(Radio.flush.__globals__, paired_device=lambda address:
                                    self.bond if address == self.phone_address else None))

    def subscribe(self, central):
        self.radio.peripheralManager_central_didSubscribeToCharacteristic_(self.manager, central, self.radio.tx)

    def disconnect(self, central):
        self.radio.peripheralManager_central_didUnsubscribeFromCharacteristic_(self.manager, central, self.radio.tx)

    def test_advertisement_leaves_room_for_the_full_discovery_name(self):
        advertisements = []
        manager = SimpleNamespace(startAdvertising_=advertisements.append)
        self.radio.peripheralManager_didAddService_error_(manager, object(), None)
        self.assertEqual(advertisements, [{CB.CBAdvertisementDataLocalNameKey: self.radio.name}])

    def test_direct_preserves_full_advertised_name_on_start_and_reconnect(self):
        self.radio.configure("homelink-000001", "fixture-sdk", direct=True, phone_address=self.phone_address)
        advertisements = []
        manager = SimpleNamespace(startAdvertising_=advertisements.append, isAdvertising=lambda: False)
        services = []
        manager.state = lambda: CB.CBManagerStatePoweredOn
        manager.addService_ = services.append
        self.radio.peripheralManagerDidUpdateState_(manager)
        self.assertEqual(len(services), 2)
        self.radio.peripheralManager_didAddService_error_(manager, services[1], None)
        self.assertEqual(advertisements, [])
        self.radio.peripheralManager_didAddService_error_(manager, services[0], None)
        self.subscribe(self.phone)
        self.radio.peripheralManager_central_didUnsubscribeFromCharacteristic_(manager, self.phone, self.radio.tx)
        expected = {CB.CBAdvertisementDataLocalNameKey: self.radio.name}
        self.assertEqual(advertisements, [expected, expected])

    def test_direct_accepts_only_the_bond_for_the_selected_iphone(self):
        self.radio.configure("homelink-000001", "fixture-sdk", direct=True, phone_address=self.phone_address)
        self.subscribe(self.other)
        self.assertIsNone(self.radio.central)
        self.assertEqual(self.write(self.other, self.radio.rx, b'{}'), CB.CBATTErrorInsufficientAuthorization)
        self.subscribe(self.phone)
        self.assertEqual(self.radio.central, self.phone)
        self.disconnect(self.phone)
        self.bond.isPaired = lambda: False
        self.subscribe(self.phone)
        self.assertIsNone(self.radio.central)

    def test_direct_refuses_an_unresolved_bond(self):
        for device in (None, SimpleNamespace(isPaired=lambda: True),
                       SimpleNamespace(isPaired=lambda: True, peripheral=lambda: None)):
            with self.subTest(device=device):
                self.bond = device
                self.radio.configure("homelink-000001", "fixture-sdk", direct=True, phone_address=self.phone_address)
                self.subscribe(self.phone)
                self.assertIsNone(self.radio.central)

    def test_mgcommands_discovery_and_status_are_independent_of_link_setup(self):
        self.radio.configure("homelink-000001", "fixture-sdk", direct=True, phone_address=self.phone_address)
        services = {}
        self.manager.state = lambda: CB.CBManagerStatePoweredOn
        self.manager.addService_ = lambda service: services.update({service.UUID().UUIDString(): service})
        self.radio.peripheralManagerDidUpdateState_(self.manager)
        mg = services["65E6635D-174A-4AF0-805E-D1EDED7C2A63"]
        ctrl, data = mg.characteristics()
        self.assertEqual(ctrl.UUID().UUIDString(), "732CE4AB-9F36-4F11-9147-0BAC4FCE97C4")
        self.assertEqual(data.UUID().UUIDString(), "5B84AFDF-3B31-4FEF-89E6-514A4A97ABB3")
        for ch in (ctrl, data):
            self.assertEqual(ch.properties(), CB.CBCharacteristicPropertyNotify | CB.CBCharacteristicPropertyWriteWithoutResponse)
        self.assertEqual(self.radio.controller.device_info()["mgcommands"], 1)
        self.radio.peripheralManager_central_didSubscribeToCharacteristic_(self.manager, self.phone, ctrl)
        self.assertEqual(self.write(self.phone, ctrl, bytes([10])), CB.CBATTErrorSuccess)
        sent = []
        self.radio.manager = self.manager
        self.manager.updateValue_forCharacteristic_onSubscribedCentrals_ = lambda *args: False
        self.radio.flush()
        self.manager.updateValue_forCharacteristic_onSubscribedCentrals_ = lambda *args: sent.append(args) or True
        self.radio.peripheralManager_central_didSubscribeToCharacteristic_(self.manager, self.phone, data)
        self.radio.flush()
        self.assertEqual(sent, [(bytes([8, 0]), ctrl, [self.phone]), (bytes([16, 10]), ctrl, [self.phone])])
        self.subscribe(self.phone)
        self.radio.peripheralManager_central_didUnsubscribeFromCharacteristic_(self.manager, self.phone, data)
        self.assertEqual(self.radio.central, self.phone)
        self.assertEqual(self.write(self.other, ctrl, bytes([10])), CB.CBATTErrorInsufficientAuthorization)
        self.assertEqual(self.write(self.phone, ctrl, bytes([5])), CB.CBATTErrorSuccess)
        self.radio.flush()
        self.assertEqual(sent[-1], (bytes([25, 5, 1, 1, 0]), ctrl, [self.phone]))

    def write(self, peer, characteristic, value):
        request = SimpleNamespace(central=lambda: peer, characteristic=lambda: characteristic,
                                  offset=lambda: 0, value=lambda: value)
        self.radio.peripheralManager_didReceiveWriteRequests_(self.manager, [request])
        return self.status[-1]

    def displayed_code(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.radio.peripheralManagerDidStartAdvertising_error_(self.manager, None)
        return json.loads(output.getvalue())["proof"]

    def test_unverified_subscriber_never_reserves_the_gadget(self):
        self.subscribe(self.other)
        self.assertIsNone(self.radio.central)
        self.assertEqual(self.write(self.other, self.radio.rx, b'{}'), CB.CBATTErrorInsufficientAuthorization)
        self.disconnect(self.other)
        self.assertEqual(self.write(self.phone, self.radio.verify_char, bytes.fromhex(self.displayed_code())),
                         CB.CBATTErrorSuccess)
        self.subscribe(self.phone)
        self.assertEqual(self.radio.central, self.phone)

    def test_wrong_verification_does_not_claim_the_gadget(self):
        self.assertEqual(self.write(self.other, self.radio.verify_char, b"invalid"), CB.CBATTErrorInsufficientAuthorization)
        self.assertIsNone(self.radio.owner_id)
        self.assertEqual(self.write(self.phone, self.radio.verify_char, self.displayed_code().upper().encode()),
                         CB.CBATTErrorSuccess)
        self.assertEqual(self.radio.owner_id, self.phone.identifier())

    def test_only_verified_phone_can_reconnect_and_send_protocol_messages(self):
        code = bytes.fromhex(self.displayed_code())
        self.assertEqual(self.write(self.phone, self.radio.verify_char, code), CB.CBATTErrorSuccess)
        self.assertEqual(self.write(self.other, self.radio.verify_char, code), CB.CBATTErrorInsufficientAuthorization)
        self.subscribe(self.other)
        self.assertIsNone(self.radio.central)
        self.subscribe(self.phone)
        self.disconnect(self.phone)
        self.subscribe(self.other)
        self.assertIsNone(self.radio.central)
        self.subscribe(self.phone)
        received = []
        self.radio.controller = SimpleNamespace(handle_message=received.append, provisioning=False)
        self.assertEqual(self.write(self.other, self.radio.rx, b'{}'), CB.CBATTErrorInsufficientAuthorization)
        self.assertEqual(self.write(self.phone, self.radio.rx, b'{"action":"get_device_info"}'), CB.CBATTErrorSuccess)
        self.assertEqual(received, [b'{"action":"get_device_info"}'])

    def test_proof_characteristic_requires_an_encrypted_write_with_response(self):
        services = []
        self.radio.peripheralManagerDidUpdateState_(SimpleNamespace(state=lambda: CB.CBManagerStatePoweredOn,
                                                                    addService_=services.append))
        characteristic, = [item for item in services[0].characteristics()
                           if item.UUID().UUIDString().lower() == module["VERIFY"]]
        self.assertEqual(characteristic.properties(), CB.CBCharacteristicPropertyWrite)
        self.assertEqual(characteristic.permissions(), CB.CBAttributePermissionsWriteEncryptionRequired)
        self.assertEqual(characteristic.descriptors()[0].value(), "MuseKnock verification")

    def start_press_session(self):
        self.radio.configure("homelink-000001", "fixture-sdk", direct=True, phone_address=self.phone_address)
        self.subscribe(self.phone)
        pairing = self.radio.controller._pairing
        self.assertEqual(pairing.device_info()["pairing_policy"], "confirm_press")
        # Official Linux SDK community_v5 vector. Fixed keys exist only in this test.
        pairing._generate_key = lambda: ec.derive_private_key(2, ec.SECP256R1())
        pairing._random_bytes = lambda size: b64url_decode("EBESExQVFhcYGRobHB0eHw")
        hello = {"action": "pairing_client_hello", "version": 5, "pairing_auth": "none",
                 "pairing_policy": "confirm_press", "mobile_pub": "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
                 "mobile_nonce": "AAECAwQFBgcICQoLDA0ODw"}
        self.hello = json.dumps(hello).encode()
        self.radio.inspect_discovery(self.hello)
        assembler = module["ChunkAssembler"]()
        while not self.radio.outbox.empty():
            raw = assembler.feed(self.radio.outbox.get_nowait())
        ready = json.loads(raw)
        self.assertEqual(ready["transcript_hash"], "4JPG41T-py33iUwUikEuwGB9fRWtuCVZ487wR9rmf_0")
        self.assertEqual(ready["session_id"], "9ZhHd6Rbkqedw5ffaHFDBA")
        self.assertIsNone(self.radio.approval)
        return {"action": "pairing_encrypted", "session_id": ready["session_id"],
                "counter": "0", "ciphertext": "LO2pD7qlezotlO0Ouabt8DJxV9hOKXgbwZIOrDoxNh-MouF8", "tag": "WLUUWnL6UoWRaJ5Wd5jXhw"}

    def test_press_requires_authenticated_finished_and_current_local_consent(self):
        for decision in (0, 1):
            with self.subTest(decision=decision):
                finished = self.start_press_session()
                dialog = SimpleNamespace(poll=lambda: decision)
                with patch.dict(module["Radio"].flush.__globals__, confirm_phone=lambda name: dialog):
                    self.radio.inspect_discovery(json.dumps(finished).encode())
                self.assertIsNotNone(self.radio.approval)
                self.assertFalse(self.radio.controller._pairing.confirmed)
                self.assertEqual(self.radio.controller._pairing.mark_provisioning(), 0)
                self.radio.manager = SimpleNamespace(updateValue_forCharacteristic_onSubscribedCentrals_=lambda *args: True)
                self.radio.flush()
                self.assertEqual(self.radio.controller._pairing.confirmed, decision == 0)
                self.assertEqual(bool(self.radio.controller._pairing.mark_provisioning()), decision == 0)

    def test_peer_receives_sdk_token_only_in_confirmed_record(self):
        finished = self.start_press_session()
        self.assertNotIn("sdk_token", self.radio.controller.device_info())
        decision = [None]
        dialog = SimpleNamespace(poll=lambda: decision[0])
        packets = []
        self.radio.manager = SimpleNamespace(updateValue_forCharacteristic_onSubscribedCentrals_=
                                             lambda data, *_: packets.append(data) or True)
        with patch.dict(module["Radio"].flush.__globals__, confirm_phone=lambda name: dialog):
            self.radio.inspect_discovery(json.dumps(finished).encode())

        # Mobile receive key from the same official community_v5 vector.
        key = AESGCM(bytes.fromhex("2208c6d80caa35cd71a5d89ae5f1bf0856e01def5a5e23c82aba926847631e0c"))
        for counter, expected in enumerate((
            {"type": "status", "status": "confirm_required"},
            {"type": "status", "status": "pairing_confirmed", "sdk_token": "fixture-sdk"},
        )):
            if counter == 1:
                decision[0] = 0
            self.radio.flush()
            while self.radio.pending or not self.radio.outbox.empty():
                self.radio.next_notification_at = 0
                self.radio.flush()
            assembler = module["ChunkAssembler"]()
            messages = [raw for packet in packets if (raw := assembler.feed(packet)) is not None]
            packets.clear()
            self.assertEqual(len(messages), 1)
            envelope = json.loads(messages[0])
            self.assertEqual(envelope["type"], "pairing_encrypted")
            self.assertEqual(envelope["counter"], str(counter))
            body = b64url_decode(envelope["ciphertext"]) + b64url_decode(envelope["tag"])
            decoded = key.decrypt(record_nonce(1, counter), body, record_aad(finished["session_id"], 1, counter))
            self.assertEqual(json.loads(decoded), expected)

    def test_invalid_finished_never_opens_a_dialog(self):
        finished = self.start_press_session()
        finished["tag"] = ""
        self.radio.inspect_discovery(json.dumps(finished).encode())
        self.assertIsNone(self.radio.approval)
        self.assertFalse(self.radio.controller._pairing.confirmed)
        self.assertIsNotNone(self.radio.stopped)

    def test_expired_press_cannot_release_the_sdk_token(self):
        finished = self.start_press_session()
        pairing = self.radio.controller._pairing
        now = [pairing._clock()]
        pairing._clock = lambda: now[0]
        dialog = SimpleNamespace(poll=lambda: 0)
        with patch.dict(module["Radio"].flush.__globals__, confirm_phone=lambda name: dialog):
            self.radio.inspect_discovery(json.dumps(finished).encode())
        now[0] += 61
        self.radio.flush()
        self.assertIsNone(self.radio.owner_id)
        self.assertFalse(pairing.confirmed)
        self.assertIsNotNone(self.radio.stopped)

    def test_disconnect_invalidates_direct_approval(self):
        finished = self.start_press_session()
        terminated = []
        dialog = SimpleNamespace(poll=lambda: None, terminate=lambda: terminated.append(True), wait=lambda: 0)
        with patch.dict(module["Radio"].flush.__globals__, confirm_phone=lambda name: dialog):
            self.radio.inspect_discovery(json.dumps(finished).encode())
            self.disconnect(self.phone)
            self.subscribe(self.other)
            self.radio.flush()
        self.assertEqual(terminated, [True])
        self.assertIsNone(self.radio.owner_id)
        self.assertFalse(self.radio.controller._pairing.confirmed)

    def test_network_probe_observes_recovery(self):
        network = module["Network"]()
        with patch.dict(module["Network"].is_online.__globals__, is_online=iter([False, True]).__next__):
            self.assertFalse(network.is_online())
            self.assertTrue(network.is_online())

    def test_notifications_are_spaced_like_the_upstream_linux_transport(self):
        sent = []
        now = [0.0]
        self.radio.central = self.phone
        self.radio.manager = SimpleNamespace(
            updateValue_forCharacteristic_onSubscribedCentrals_=
            lambda packet, characteristic, centrals: sent.append(packet) or True)
        self.radio.send_packets([b"first", b"second", b"third"])

        with patch.object(module["time"], "monotonic", side_effect=lambda: now[0]):
            for instant, expected in ((0.0, [b"first"]),
                                      (0.049, [b"first"]),
                                      (0.05, [b"first", b"second"]),
                                      (0.099, [b"first", b"second"]),
                                      (0.10, [b"first", b"second", b"third"])):
                now[0] = instant
                self.radio.flush()
                self.assertEqual(sent, expected)

    def test_failed_notification_retries_without_losing_or_reordering_packets(self):
        attempts = []
        outcomes = iter([False, True, True])
        now = [0.0]
        self.radio.central = self.phone

        def update(packet, characteristic, centrals):
            attempts.append(packet)
            return next(outcomes)

        self.radio.manager = SimpleNamespace(updateValue_forCharacteristic_onSubscribedCentrals_=update)
        self.radio.send_packets([b"first", b"second"])
        with patch.object(module["time"], "monotonic", side_effect=lambda: now[0]):
            self.radio.flush()
            self.radio.flush()
            now[0] = 0.05
            self.radio.flush()
        self.assertEqual(attempts, [b"first", b"first", b"second"])

    def test_device_info_response_reassembles_after_paced_notifications(self):
        sent = []
        now = [0.0]
        self.radio.central = self.phone
        self.radio.controller._network = SimpleNamespace(is_online=lambda: True)
        self.radio.manager = SimpleNamespace(
            updateValue_forCharacteristic_onSubscribedCentrals_=
            lambda packet, characteristic, centrals: sent.append(packet) or True)
        with contextlib.redirect_stdout(io.StringIO()), patch.object(
                module["time"], "monotonic", side_effect=lambda: now[0]):
            self.radio.inspect_discovery(b'{"action":"get_device_info"}')
            while self.radio.pending is not None or not self.radio.outbox.empty():
                self.radio.flush()
                now[0] += 0.05

        assembler = module["ChunkAssembler"]()
        responses = [response for packet in sent if (response := assembler.feed(packet)) is not None]
        self.assertGreater(len(sent), 1)
        self.assertEqual(len(responses), 1)
        info = json.loads(responses[0])
        self.assertEqual(info["type"], "device_info")
        self.assertEqual(info["node_id"], "homelink-000001")
        self.assertEqual(info["model"], "hatch_link")

    def test_provision_releases_only_device_refresh_and_requires_worker_ack(self):
        creds = SimpleNamespace(refresh_token="fixture-refresh", access_token="fixture-access", username="fixture-user")
        self.write(self.phone, self.radio.verify_char, bytes.fromhex(self.displayed_code()))
        self.subscribe(self.phone)
        for reply in ("saved\n", ""):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), patch.object(sys, "stdin", io.StringIO(reply)):
                if reply:
                    self.radio.provision(creds, lambda save: save())
                else:
                    with self.assertRaises(module["ProvisionFailed"]):
                        self.radio.provision(creds, lambda save: save())
            self.assertEqual(json.loads(out.getvalue()), {"refreshToken": "fixture-refresh"})

    def test_direct_provision_waits_for_worker_ack_before_auth_ok(self):
        for reply, expected in (("saved\n", "auth_ok"), ("", "error_auth_failed")):
            with self.subTest(reply=reply):
                self.start_confirmed_session()
                controller = self.radio.controller
                self.assertEqual(controller.device_info().get("wifi"), "none")
                pairing = controller._pairing
                waiting, release, answered = threading.Event(), threading.Event(), threading.Event()
                responses = []

                def receive_ack():
                    waiting.set()
                    release.wait(2)
                    return reply

                def status(value, generation):
                    responses.append(value)
                    answered.set()

                controller.send_status = status
                store = SimpleNamespace(readline=receive_ack)
                with contextlib.redirect_stdout(io.StringIO()) as output, patch.object(sys, "stdin", store):
                    controller.handle_message(b'{"action":"provision_v2","token_type":"device",'
                                              b'"access_token":"fixture-access","refresh_token":"fixture-refresh"}',
                                              decrypted=True)
                    self.assertTrue(waiting.wait(2))
                    self.assertEqual(json.loads(output.getvalue()), {"refreshToken": "fixture-refresh"})
                    self.assertEqual(responses, [])
                    self.radio.inspect_discovery(self.hello)
                    self.assertEqual(responses, [])
                    self.assertEqual(pairing.state, PairingState.PROVISIONING)
                    release.set()
                    self.assertTrue(answered.wait(2))
                    self.assertEqual(responses, [expected])

    def start_confirmed_session(self):
        finished = self.start_press_session()
        pairing = self.radio.controller._pairing
        generation = pairing.handle_client_finished(json.loads(pairing.decrypt(finished)))
        self.assertTrue(pairing.press(generation))
        return pairing

    def begin_final_notification(self):
        pairing = self.start_confirmed_session()
        self.radio.packet_length = 20
        self.radio.provisioning.set()
        self.radio.controller.send_status("auth_ok", pairing.mark_provisioning())
        return pairing

    def test_reset_session_cannot_queue_auth_ok(self):
        pairing = self.start_confirmed_session()
        generation = pairing.mark_provisioning()
        pairing.reset()
        self.radio.controller.send_status("auth_ok", generation)
        self.assertTrue(self.radio.outbox.empty())
        self.assertFalse(self.radio.completed.is_set())
        self.assertIsNotNone(self.radio.stopped)

    def test_saved_worker_needs_last_notification_accepted_by_bluetooth(self):
        self.begin_final_notification()
        accept = [False]
        sent = []
        def submit(packet, _, peers):
            if accept[0]:
                sent.append((packet, peers))
            return accept[0]

        self.radio.manager = SimpleNamespace(updateValue_forCharacteristic_onSubscribedCentrals_=submit)
        self.radio.flush()
        self.assertFalse(self.radio.completed.is_set())
        accept[0] = True
        assembler = module["ChunkAssembler"]()
        for _ in range(64):
            self.radio.next_notification_at = 0
            self.radio.flush()
            packet, peers = sent[-1]
            self.assertEqual(peers, [self.phone])
            if assembler.feed(packet):
                break
            self.assertFalse(self.radio.completed.is_set())
        self.assertTrue(self.radio.completed.is_set())
        self.disconnect(self.phone)
        self.assertTrue(self.radio.completed.is_set())

    def test_disconnect_or_expiry_during_final_notification_is_not_success(self):
        for reason in ("disconnect", "expire"):
            with self.subTest(reason=reason):
                pairing = self.begin_final_notification()
                self.radio.manager = SimpleNamespace(updateValue_forCharacteristic_onSubscribedCentrals_=lambda *_: True)
                self.radio.flush()
                if reason == "disconnect":
                    self.disconnect(self.phone)
                else:
                    pairing._deadline = pairing._clock() - 1
                self.radio.next_notification_at = 0
                self.radio.flush()
                self.assertFalse(self.radio.completed.is_set())
                self.assertIsNotNone(self.radio.stopped)

    def test_disconnected_session_never_releases_credentials(self):
        self.radio.stopped = "disconnected"
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(module["ProvisionFailed"]):
            self.radio.provision(SimpleNamespace(refresh_token="fixture-refresh"), lambda save: save())
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
