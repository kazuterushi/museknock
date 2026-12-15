"""Public capability discovery for the one-shot Mac pairing peripheral.

Wire values come from facebookincubator/muse-gadget-sdk protocols/mgcommands.h.
The Mac streams no media. It accepts request_status and advertises just that
command. Link Setup owns user confirmation, encrypted records and provisioning.
"""
from collections import deque

import CoreBluetooth as CB

SERVICE = "65E6635D-174A-4AF0-805E-D1EDED7C2A63"
CONTROL = "732CE4AB-9F36-4F11-9147-0BAC4FCE97C4"
DATA = "5B84AFDF-3B31-4FEF-89E6-514A4A97ABB3"

REQUEST_STATUS = 10
CHANGE_DATA_TYPE = 8
SUPPORTED_FEATURES = 16
ERROR = 25
ERROR_DATA_CODE = 1
UNSUPPORTED = 1
MAX_PENDING = 32


class GadgetCommands:
    def __init__(self):
        uuid = CB.CBUUID.UUIDWithString_
        props = CB.CBCharacteristicPropertyWriteWithoutResponse | CB.CBCharacteristicPropertyNotify
        self.control, self.data = (
            CB.CBMutableCharacteristic.alloc().initWithType_properties_value_permissions_(
                uuid(value), props, None, CB.CBAttributePermissionsWriteable)
            for value in (CONTROL, DATA)
        )
        self.service = CB.CBMutableService.alloc().initWithType_primary_(uuid(SERVICE), True)
        self.service.setCharacteristics_([self.control, self.data])
        self.subscribers = {}
        self.pending = deque()

    def contains(self, characteristic):
        return characteristic.UUID() in (self.control.UUID(), self.data.UUID())

    def subscribe(self, central, characteristic):
        if characteristic.UUID() == self.control.UUID():
            self.subscribers[central.identifier()] = central

    def unsubscribe(self, central, characteristic):
        if characteristic.UUID() == self.control.UUID():
            peer = central.identifier()
            self.subscribers.pop(peer, None)
            self.pending = deque(item for item in self.pending if item[0] != peer)

    def write_requests(self, requests):
        replies = []
        for req in requests:
            peer = req.central().identifier()
            if peer not in self.subscribers or not self.contains(req.characteristic()):
                return CB.CBATTErrorInsufficientAuthorization
            if req.offset():
                return CB.CBATTErrorInvalidOffset
            if req.characteristic().UUID() == self.data.UUID():
                # No writable media stream has been negotiated.
                return CB.CBATTErrorWriteNotPermitted
            packet = bytes(req.value() or b"")
            if not packet:
                return CB.CBATTErrorInvalidAttributeValueLength
            cmd = packet[0]
            if cmd == REQUEST_STATUS:
                replies.extend([(peer, bytes([CHANGE_DATA_TYPE, 0])), (peer, bytes([SUPPORTED_FEATURES, REQUEST_STATUS]))])
            else:
                replies.append((peer, bytes([ERROR, cmd, ERROR_DATA_CODE, UNSUPPORTED, 0])))
            if len(self.pending) + len(replies) > MAX_PENDING:
                return CB.CBATTErrorInsufficientResources
        self.pending.extend(replies)
        return CB.CBATTErrorSuccess

    def flush(self, manager):
        while self.pending:
            peer, frame = self.pending[0]
            if not manager.updateValue_forCharacteristic_onSubscribedCentrals_(
                    frame, self.control, [self.subscribers[peer]]):
                return
            self.pending.popleft()
