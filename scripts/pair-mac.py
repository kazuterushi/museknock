# /// script
# requires-python = ">=3.13,<3.14"
# dependencies = [
#   "pyobjc-framework-CoreBluetooth==13.0",
#   "musegadget @ https://github.com/facebookincubator/muse-gadget-sdk/archive/e17081a45941415d483642dbe21c2a2e6ef85a13.tar.gz#subdirectory=linux&sha256=dcb48c9771a895f5a1f2d18e2d67795461a78138c897e5bddf112f4f9d212ad5",
# ]
# ///
"""One-shot macOS radio transport for the upstream Muse pairing controller."""
import json
import logging
import queue
import re
import secrets
import subprocess
import sys
import threading
import time

import CoreBluetooth as CB
import objc
from Foundation import NSBundle, NSDate, NSObject, NSRunLoop
from musegadget.ble_framing import CHUNK_STAGGER_S, ChunkAssembler
from musegadget.ble_setup import ProvisionFailed
from musegadget.identity import Identity
from musegadget.network import is_online
from musegadget.pairing import PairingSession

from mgcommands import GadgetCommands
from press_pairing import CompletionFragment, MacSetupController, PressPairingSession, PressSetupController

SERVICE = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c"
RX = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01"
TX = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c"
VERIFY = "85e19772-32cc-4ee7-a3a0-d42253ca20ec"


def emit(**fields):
    print(json.dumps(fields), flush=True)


def select_phone_address():
    script = """set answer to display dialog "On the iPhone you want to pair, open Settings → General → About and copy the Bluetooth address. Enter all six pairs here, then open Muse on that iPhone." with title "Select your iPhone" default answer "" buttons {"Cancel", "Continue"} default button "Continue" giving up after 180
        if gave up of answer then error number -128
        return text returned of answer"""
    result = subprocess.run(["/usr/bin/osascript", "-e", script], stdin=subprocess.DEVNULL,
                            capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("iPhone selection was cancelled.")
    address = result.stdout.strip().upper().replace("-", ":")
    if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", address):
        raise RuntimeError("Enter the full Bluetooth address from Settings → General → About on your iPhone.")
    bundle = NSBundle.bundleWithPath_("/System/Library/Frameworks/IOBluetooth.framework")
    if not bundle or not bundle.load():
        raise RuntimeError("macOS could not load IOBluetooth.")
    return address


def paired_device(address):
    return objc.lookUpClass("IOBluetoothDevice").deviceWithAddressString_(address)


def matches_bond(device, central):
    # IOBluetooth exposes the CoreBluetooth peer on some macOS versions.
    # Unresolved identities and unpaired addresses cannot authorize a subscriber.
    if device is None or not device.isPaired():
        return False
    peripheral = getattr(device, "peripheral", lambda: None)()
    return peripheral is not None and peripheral.identifier() == central.identifier()


def confirm_phone(name):
    script = """on run argv
        set msg to "Your selected iPhone is requesting access to " & item 1 of argv & " in Muse. Allow this iPhone to receive your Gadget SDK token?"
        set answer to display dialog msg with title "Pair MuseKnock" buttons {"Cancel", "Allow"} default button "Cancel" cancel button "Cancel" giving up after 60
        if gave up of answer or button returned of answer is not "Allow" then error number -128
    end run"""
    return subprocess.Popen(["/usr/bin/osascript", "-e", script, name], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Network:
    def is_online(self):
        return is_online()

    def current_connection_entry(self):
        emit(progress="network")
        return {"ssid": "Use current connection", "rssi": -40, "secure": False}


class Radio(NSObject, protocols=[objc.protocolNamed("CBPeripheralManagerDelegate")]):
    @objc.python_method
    def configure(self, node, sdk, direct=False, phone_address=None):
        suffix = re.fullmatch(r"homelink-([a-f0-9]{6})", node)
        if not suffix:
            raise ValueError("Unsupported Worker node ID")
        identity = Identity("02:00:00:" + bytes.fromhex(suffix[1]).hex(":"))
        if identity.setup_node_id != node:
            raise ValueError("Worker identity mismatch")
        self.name = identity.ble_name
        self.central = None
        self.direct = direct
        self.phone_address = phone_address
        self.commands = GadgetCommands() if direct else None
        self.publishing = set()
        self.approval = None
        self.owner_id = None
        self.provisioning = threading.Event()
        self.stopped = None
        self.completed = threading.Event()
        self.proof = secrets.token_bytes(8)
        self.outbox = queue.Queue(maxsize=512)
        self.pending = None
        self.next_notification_at = 0.0
        self.discovery = ChunkAssembler()
        self.packet_length = 20
        self.last_notification = b""
        session = PressPairingSession if direct else PairingSession
        controller = PressSetupController if direct else MacSetupController
        options = {"request_press": self.request_press} if direct else {}
        self.controller = controller(
            pairing=session(node_id=node, device_id=identity.device_id,
                                   mac=identity.mac, firmware_version="1.0.0", sdk_token=sdk),
            identity=identity, version="1.0.0", transport=self, network=Network(),
            provision=self.provision,
            **options,
        )

    @objc.python_method
    def provision(self, credentials, commit):
        def begin_upload():
            if self.central is None or self.stopped is not None:
                return False
            self.provisioning.set()
            return True

        if not commit(begin_upload):
            raise ProvisionFailed("error_pairing_decrypt")
        emit(refreshToken=credentials.refresh_token)
        if sys.stdin.readline().strip() != "saved":
            raise ProvisionFailed("error_auth_failed")

    @objc.python_method
    def send_packets(self, packets):
        for packet in packets:
            self.outbox.put(packet, timeout=2)

    @objc.python_method
    def mtu(self):
        return self.packet_length + 3

    @objc.python_method
    def disconnect(self, delay):
        self.stopped = "The phone disconnected or Muse rejected the encrypted pairing."

    def peripheralManagerDidUpdateState_(self, manager):
        state = manager.state()
        if state in (CB.CBManagerStateUnknown, CB.CBManagerStateResetting):
            return
        if state != CB.CBManagerStatePoweredOn:
            self.stopped = "Enable Bluetooth and allow Bluetooth access for your terminal in macOS System Settings."
            return
        uuid = CB.CBUUID.UUIDWithString_
        service = CB.CBMutableService.alloc().initWithType_primary_(uuid(SERVICE), True)
        self.rx = CB.CBMutableCharacteristic.alloc().initWithType_properties_value_permissions_(
            uuid(RX), CB.CBCharacteristicPropertyWrite | CB.CBCharacteristicPropertyWriteWithoutResponse,
            None, CB.CBAttributePermissionsWriteEncryptionRequired)
        self.tx = CB.CBMutableCharacteristic.alloc().initWithType_properties_value_permissions_(
            uuid(TX), CB.CBCharacteristicPropertyRead | CB.CBCharacteristicPropertyNotifyEncryptionRequired,
            None, CB.CBAttributePermissionsReadEncryptionRequired)
        if self.direct:
            service.setCharacteristics_([self.rx, self.tx])
            self.publishing = {service.UUID(), self.commands.service.UUID()}
            manager.addService_(service)
            manager.addService_(self.commands.service)
            return
        self.verify_char = CB.CBMutableCharacteristic.alloc().initWithType_properties_value_permissions_(
            uuid(VERIFY), CB.CBCharacteristicPropertyWrite, None, CB.CBAttributePermissionsWriteEncryptionRequired)
        description = CB.CBMutableDescriptor.alloc().initWithType_value_(
            uuid(CB.CBUUIDCharacteristicUserDescriptionString), "MuseKnock verification")
        self.verify_char.setDescriptors_([description])
        service.setCharacteristics_([self.rx, self.tx, self.verify_char])
        manager.addService_(service)

    def peripheralManager_didAddService_error_(self, manager, service, error):
        if error:
            self.stopped = "macOS could not publish the Bluetooth service."
            return
        if self.stopped:
            return
        if self.direct:
            self.publishing.discard(service.UUID())
            if self.publishing:
                return
        self.advertise(manager)

    @objc.python_method
    def advertise(self, manager):
        # Leave room for the full name Muse scans for. The service UUID is in GATT.
        manager.startAdvertising_({CB.CBAdvertisementDataLocalNameKey: self.name})

    def peripheralManagerDidStartAdvertising_error_(self, manager, error):
        if error:
            self.stopped = "macOS could not advertise the pairing service."
        elif self.direct:
            emit(directAdvertising=self.name)
        elif self.owner_id is None:
            emit(advertising=self.name, proof=self.proof.hex(), service=SERVICE, characteristic=VERIFY)

    def peripheralManager_central_didSubscribeToCharacteristic_(self, manager, central, characteristic):
        if self.commands and self.commands.contains(characteristic):
            self.commands.subscribe(central, characteristic)
            return
        if self.stopped or characteristic.UUID() != self.tx.UUID():
            return
        peer_id = central.identifier()
        if self.direct and (not self.phone_address or not matches_bond(paired_device(self.phone_address), central)):
            emit(progress="unrecognized")
            return
        if self.central is not None and self.central.identifier() != peer_id:
            return
        if (not self.direct or self.owner_id is not None) and self.owner_id != peer_id:
            return
        self.central = central
        self.packet_length = central.maximumUpdateValueLength()
        emit(progress="subscribed")

    def peripheralManager_central_didUnsubscribeFromCharacteristic_(self, manager, central, characteristic):
        if self.commands and self.commands.contains(characteristic):
            self.commands.unsubscribe(central, characteristic)
            return
        if self.central is not None and self.central.identifier() == central.identifier():
            self.cancel_approval()
            self.controller.on_disconnect()
            self.central = None
            self.discovery.reset()
            self.pending = None
            self.next_notification_at = 0.0
            self.last_notification = b""
            while not self.outbox.empty():
                self.outbox.get_nowait()
            if self.provisioning.is_set():
                self.stopped = "The phone disconnected during credential verification."
            else:
                emit(progress="reconnect")
                if not manager.isAdvertising():
                    self.advertise(manager)

    def peripheralManager_didReceiveReadRequest_(self, manager, req):
        if req.characteristic().UUID() != self.tx.UUID() or (
                self.central is None or req.central().identifier() != self.central.identifier()):
            result = CB.CBATTErrorReadNotPermitted
        elif req.offset() > len(self.last_notification):
            result = CB.CBATTErrorInvalidOffset
        else:
            req.setValue_(self.last_notification[req.offset():])
            result = CB.CBATTErrorSuccess
        manager.respondToRequest_withResult_(req, result)

    def peripheralManager_didReceiveWriteRequests_(self, manager, requests):
        first = requests[0]
        if self.commands and self.commands.contains(first.characteristic()):
            result = CB.CBATTErrorUnlikelyError if self.stopped else self.commands.write_requests(requests)
            manager.respondToRequest_withResult_(first, result)
            return
        if not self.direct and first.characteristic().UUID() == self.verify_char.UUID():
            value = bytes(first.value() or b"")
            if re.fullmatch(rb"[0-9a-fA-F]{16}", value):
                value = bytes.fromhex(value.decode("ascii"))
            authorized = (
                len(requests) == 1 and first.offset() == 0 and self.stopped is None
                and self.proof is not None and secrets.compare_digest(self.proof, value)
            )
            if authorized:
                self.owner_id = first.central().identifier()
                self.proof = None
                emit(verified=True)
            result = CB.CBATTErrorSuccess if authorized else CB.CBATTErrorInsufficientAuthorization
            manager.respondToRequest_withResult_(first, result)
            return
        for req in requests:
            if (self.central is None or req.central().identifier() != self.central.identifier() or
                    req.characteristic().UUID() != self.rx.UUID() or req.offset() != 0 or self.stopped):
                manager.respondToRequest_withResult_(requests[0], CB.CBATTErrorInsufficientAuthorization)
                return
        for req in requests:
            packet = bytes(req.value() or b"")
            self.inspect_discovery(packet)
        manager.respondToRequest_withResult_(requests[0], CB.CBATTErrorSuccess)

    @objc.python_method
    def inspect_discovery(self, packet):
        if self.provisioning.is_set() or self.controller.provisioning:
            return
        raw = self.discovery.feed(packet)
        if raw is None or len(raw) > 8192:
            return
        try:
            message = json.loads(raw)
        except (ValueError, RecursionError):
            return
        if not isinstance(message, dict):
            return
        action = message.get("action")
        if self.direct and action == "pairing_client_hello":
            self.cancel_approval()
        if self.direct and action not in ("get_device_info", "pairing_client_hello", "pairing_encrypted"):
            return
        if action in ("get_device_info", "wifi_scan", "pairing_client_hello"):
            emit(progress={"get_device_info": "identity", "wifi_scan": "scan", "pairing_client_hello": "handshake"}[action])
        self.controller.handle_message(raw)

    @objc.python_method
    def request_press(self, generation):
        try:
            self.approval = (confirm_phone(self.name), generation)
        except OSError:
            self.stopped = "Could not open the Mac pairing confirmation."

    @objc.python_method
    def cancel_approval(self):
        if self.approval is not None:
            dialog, _ = self.approval
            self.approval = None
            if dialog.poll() is None:
                dialog.terminate()
            dialog.wait()

    @objc.python_method
    def flush(self):
        if self.commands and self.commands.pending and not self.stopped:
            self.commands.flush(self.manager)
        if self.approval is not None and self.central is not None and not self.stopped:
            dialog, generation = self.approval
            result = dialog.poll()
            if result is not None:
                self.approval = None
                if result != 0:
                    self.stopped = "Mac pairing approval was cancelled or timed out."
                    return
                if not self.controller.approve(generation):
                    self.stopped = "The pairing request expired before the Mac approved it."
                    return
                self.owner_id = self.central.identifier()
        while self.central and not self.stopped:
            if self.pending is None:
                try:
                    self.pending = self.outbox.get_nowait()
                except queue.Empty:
                    return
            now = time.monotonic()
            # Match the notification cadence of the upstream Linux transport.
            if now < self.next_notification_at:
                return
            fragment = self.pending
            packet = fragment
            if isinstance(fragment, CompletionFragment):
                if not self.controller.can_send_completion(fragment.generation):
                    self.stopped = "The pairing session expired before the completion notification was sent."
                    return
                packet = fragment.data
            if not self.manager.updateValue_forCharacteristic_onSubscribedCentrals_(
                    packet, self.tx, [self.central]):
                return
            if isinstance(fragment, CompletionFragment) and fragment.last:
                self.completed.set()
            self.last_notification = packet
            self.pending = None
            self.next_notification_at = now + CHUNK_STAGGER_S


def run():
    logging.disable(logging.CRITICAL)  # Only the fixed IPC messages may leave this process.
    radio = Radio.alloc().init()
    config = json.loads(sys.stdin.readline())
    direct = config.get("direct") is True
    radio.configure(config["nodeId"], config["sdkToken"], direct=direct,
                    phone_address=select_phone_address() if direct else None)
    radio.manager = CB.CBPeripheralManager.alloc().initWithDelegate_queue_(radio, None)
    deadline = time.monotonic() + 600
    done_at = None
    try:
        while time.monotonic() < deadline:
            with objc.autorelease_pool():
                NSRunLoop.currentRunLoop().runUntilDate_(NSDate.dateWithTimeIntervalSinceNow_(0.025))
                radio.flush()
                if radio.completed.is_set():
                    done_at = done_at or time.monotonic()
                    if time.monotonic() - done_at > 0.75 or radio.stopped:
                        return
                if radio.stopped:
                    raise RuntimeError(radio.stopped)
        raise RuntimeError("The ten-minute Bluetooth pairing window expired.")
    finally:
        radio.cancel_approval()
        radio.manager.stopAdvertising()
        radio.manager.removeAllServices()


if __name__ == "__main__":
    try:
        run()
    except RuntimeError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
