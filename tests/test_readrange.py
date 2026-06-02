"""BACnet ReadRange (Trend Log) codec tests.

Round-trip tests for ReadRange requests and ReadRange-ACK responses carrying
Trend Log records, in the same style as test_codec.py: hand-constructed byte
packets, build -> parse -> assert, no mocking and no live network.

The interesting bit is the BACnetLogRecord: its timestamp is application-tagged
(Date + Time) but its logDatum real-value is *context*-tagged ([2]), which the
generic application-value parser cannot decode -- so parse_read_range_ack must
unpack it directly. test_two_records_roundtrip pins exactly that.
"""

import struct

from hvac_scanner import codec


class TestEncodeAppSigned:
    def test_small_negative(self):
        # -10 -> app Signed (tag 3), 1 byte two's-complement 0xF6
        assert codec._encode_app_signed(-10) == bytes([0x31, 0xF6])

    def test_positive_needs_two_bytes(self):
        # 200 would read as -56 in one byte, so length must be 2 (sign bit)
        assert codec._encode_app_signed(200) == bytes([0x32, 0x00, 0xC8])

    def test_boundary_127_128(self):
        assert codec._encode_app_signed(127) == bytes([0x31, 0x7F])
        assert codec._encode_app_signed(128) == bytes([0x32, 0x00, 0x80])

    def test_zero(self):
        assert codec._encode_app_signed(0) == bytes([0x31, 0x00])


class TestEncodeAppUnsigned:
    def test_one_byte(self):
        assert codec._encode_app_unsigned(1) == bytes([0x21, 0x01])

    def test_two_bytes(self):
        assert codec._encode_app_unsigned(256) == bytes([0x22, 0x01, 0x00])


class TestBuildReadRange:
    def test_service_choice_and_property(self):
        pkt = codec.build_read_range("Trend Log", 300005, count=-10, invoke_id=7)
        assert pkt[0] == 0x81                     # BVLC
        # BVLC(4) + NPDU(01 04) + APDU [00, max-apdu, invoke, service]
        assert pkt[4:6] == bytes([0x01, 0x04])    # expecting-reply NPDU
        assert pkt[6] == 0x00                      # Confirmed-Request
        assert pkt[8] == 0x07                      # invoke id
        assert pkt[9] == 0x1A                      # service 26 = ReadRange
        # Context tag 1 property = log-buffer (131)
        assert bytes([0x19, 131]) in pkt

    def test_by_position_range_bytes(self):
        # ref_index=1, count=-10 -> opening ctx3, app-unsigned 1, app-signed -10, closing ctx3
        pkt = codec.build_read_range("Trend Log", 1, ref_index=1, count=-10)
        assert bytes([0x3E, 0x21, 0x01, 0x31, 0xF6, 0x3F]) in pkt

    def test_positive_count(self):
        pkt = codec.build_read_range("Trend Log", 1, ref_index=1, count=5)
        assert bytes([0x3E, 0x21, 0x01, 0x31, 0x05, 0x3F]) in pkt


class TestParseReadRangeAck:
    def _record_bytes(self, date4, time4, value, with_status=False):
        """One BACnetLogRecord: ctx0 timestamp (app Date+Time), ctx1 real datum."""
        b = bytearray()
        b += bytes([0x0E])                              # opening ctx0
        b += bytes([0xA4]) + bytes(date4)               # app Date (tag 10)
        b += bytes([0xB4]) + bytes(time4)               # app Time (tag 11)
        b += bytes([0x0F])                              # closing ctx0
        b += bytes([0x1E])                              # opening ctx1
        b += bytes([0x2C]) + struct.pack("!f", value)   # real-value [2] (ctx tag 2, len 4)
        b += bytes([0x1F])                              # closing ctx1
        if with_status:
            b += bytes([0x2A, 0x06, 0x00])              # optional ctx2 statusFlags (bitstring)
        return bytes(b)

    def _build_rr_ack(self, records):
        """records: list of (date4, time4, value, with_status)."""
        npdu = b"\x01\x00"
        apdu = bytearray([0x30, 0x00, 0x1A])            # complex-ack, invoke, ReadRange
        apdu += bytes([0x0C]) + codec.encode_object_id("Trend Log", 300005)  # ctx0 objId
        apdu += bytes([0x19, 131])                      # ctx1 propId = log-buffer
        apdu += bytes([0x3A, 0x05, 0xA0])               # ctx3 resultFlags (bitstring)
        apdu += codec.encode_context_unsigned(4, len(records))  # ctx4 itemCount
        apdu += bytes([0x5E])                           # opening ctx5 itemData
        for d4, t4, v, st in records:
            apdu += self._record_bytes(d4, t4, v, with_status=st)
        apdu += bytes([0x5F])                           # closing ctx5
        return codec.build_bvlc(0x0A, npdu + bytes(apdu))

    def test_two_records_roundtrip(self):
        pkt = self._build_rr_ack([
            ((126, 6, 3, 3), (14, 0, 0, 0), 27.4, False),   # 2026-06-03 14:00:00.00
            ((126, 6, 3, 3), (14, 15, 0, 0), 27.6, False),  # 2026-06-03 14:15:00.00
        ])
        recs = codec.parse_read_range_ack(pkt)
        assert len(recs) == 2
        ts0, v0 = recs[0]
        ts1, v1 = recs[1]
        assert ts0 == "2026-06-03 14:00:00.00"
        assert ts1 == "2026-06-03 14:15:00.00"
        assert isinstance(v0, float) and abs(v0 - 27.4) < 1e-3
        assert abs(v1 - 27.6) < 1e-3

    def test_status_flags_optional_skipped(self):
        pkt = self._build_rr_ack([
            ((126, 6, 3, 3), (9, 30, 0, 0), 21.0, True),    # record carries statusFlags
        ])
        recs = codec.parse_read_range_ack(pkt)
        assert len(recs) == 1
        assert abs(recs[0][1] - 21.0) < 1e-3

    def test_empty_item_data_returns_empty(self):
        pkt = self._build_rr_ack([])
        assert codec.parse_read_range_ack(pkt) == []

    def test_error_response_returns_empty(self):
        # PDU type 5 = Error
        npdu = b"\x01\x00"
        apdu = bytes([0x50, 0x00, 0x1A])
        pkt = codec.build_bvlc(0x0A, npdu + apdu)
        assert codec.parse_read_range_ack(pkt) == []

    def test_garbage_returns_empty(self):
        assert codec.parse_read_range_ack(b"\x00\x01\x02") == []
