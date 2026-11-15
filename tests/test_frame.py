"""Unit tests for :mod:`p2p.frame`."""

import random
import socket
import struct
import unittest

from p2p import frame


class FakeSocket:
    """Socket stub that records how many bytes were consumed."""

    def __init__(self, data):
        self.data = bytearray(data)
        self.served = 0

    def recv(self, size):
        chunk = bytes(self.data[:size])
        del self.data[:size]
        self.served += len(chunk)
        return chunk


class FrameRoundTripTest(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(frame.MAX_FRAME, 4 * 1024 * 1024)
        self.assertEqual(frame.HEADER_SIZE, 5)

    def test_all_types_empty_payload(self):
        for mtype in frame.MsgType:
            with self.subTest(mtype=mtype):
                raw = frame.encode_frame(mtype, b"")
                self.assertEqual(raw[:4], struct.pack("!I", 1))
                decoded, = frame.FrameDecoder().feed(raw)
                self.assertEqual(decoded.msg_type, mtype)
                self.assertEqual(decoded.payload, b"")

    def test_small_payload(self):
        raw = frame.encode_frame(frame.MsgType.MSG, b"hi")
        decoded, = frame.FrameDecoder().feed(raw)
        self.assertEqual(decoded.payload, b"hi")

    def test_boundary_payload(self):
        payload = b"x" * (frame.MAX_FRAME - 1)
        raw = frame.encode_frame(frame.MsgType.FILE_CHUNK, payload)
        decoded, = frame.FrameDecoder().feed(raw)
        self.assertEqual(decoded.payload, payload)

    def test_oversize_payload_rejected(self):
        with self.assertRaises(frame.FrameTooLarge):
            frame.encode_frame(
                frame.MsgType.MSG, b"x" * frame.MAX_FRAME
            )

    def test_unknown_type_rejected(self):
        with self.assertRaises(frame.InvalidFrame):
            frame.encode_frame(0xFF, b"")

    def test_non_bytes_payload_rejected(self):
        with self.assertRaises(frame.InvalidFrame):
            frame.encode_frame(frame.MsgType.MSG, "text")


class FrameDecoderTest(unittest.TestCase):
    def setUp(self):
        self.decoder = frame.FrameDecoder()

    def test_byte_by_byte(self):
        frames = [
            frame.encode_frame(frame.MsgType.MSG, b"a"),
            frame.encode_frame(frame.MsgType.PING, b""),
            frame.encode_frame(frame.MsgType.FILE_ACK, b"bb"),
        ]
        combined = b"".join(frames)
        out = []
        for i in range(len(combined)):
            out.extend(self.decoder.feed(combined[i:i + 1]))
        self.assertEqual(
            [f.msg_type for f in out],
            [frame.MsgType.MSG, frame.MsgType.PING,
             frame.MsgType.FILE_ACK],
        )
        self.assertEqual([f.payload for f in out], [b"a", b"", b"bb"])

    def test_multiple_frames_one_feed(self):
        raw = frame.encode_frame(
            frame.MsgType.MSG, b"1"
        ) + frame.encode_frame(frame.MsgType.BYE, b"2")
        out = self.decoder.feed(raw)
        self.assertEqual(len(out), 2)

    def test_partial_frame_returns_nothing(self):
        raw = frame.encode_frame(frame.MsgType.MSG, b"hello")
        self.assertEqual(self.decoder.feed(raw[:3]), [])
        out = self.decoder.feed(raw[3:])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].payload, b"hello")

    def test_length_zero_rejected(self):
        with self.assertRaises(frame.InvalidFrame):
            self.decoder.feed(struct.pack("!I", 0))

    def test_type_unknown_rejected(self):
        raw = struct.pack("!I", 2) + b"\xff" + b"x"
        with self.assertRaises(frame.InvalidFrame):
            self.decoder.feed(raw)

    def test_too_large_rejected_before_payload(self):
        raw = struct.pack("!I", frame.MAX_FRAME + 1) + b"x" * 10
        with self.assertRaises(frame.FrameTooLarge):
            self.decoder.feed(raw)

    def test_broken_decoder_stays_broken(self):
        with self.assertRaises(frame.InvalidFrame):
            self.decoder.feed(struct.pack("!I", 0))
        with self.assertRaises(frame.InvalidFrame):
            self.decoder.feed(
                frame.encode_frame(frame.MsgType.MSG, b"x")
            )

    def test_garbage_only_frame_errors(self):
        rng = random.Random(1234)
        for _ in range(300):
            size = rng.randrange(0, 201)
            data = bytes(rng.randrange(256) for _ in range(size))
            decoder = frame.FrameDecoder()
            try:
                decoder.feed(data)
            except frame.FrameError:
                pass
            except Exception as exc:
                self.fail("unexpected exception: {!r}".format(exc))


class ReadFrameTest(unittest.TestCase):
    def test_socketpair_round_trip(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        frame.send_frame(right, frame.MsgType.MSG, b"abc")
        decoded = frame.read_frame(left)
        self.assertEqual(decoded.msg_type, frame.MsgType.MSG)
        self.assertEqual(decoded.payload, b"abc")

    def test_connection_closed(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        right.sendall(b"\x00\x00")
        right.close()
        with self.assertRaises(frame.ConnectionClosed):
            frame.read_frame(left)

    def test_oversize_does_not_read_payload(self):
        raw = struct.pack("!I", frame.MAX_FRAME + 1) + b"x" * 100
        fake = FakeSocket(raw)
        with self.assertRaises(frame.FrameTooLarge):
            frame.read_frame(fake)
        self.assertEqual(fake.served, 4)
        self.assertEqual(len(fake.data), 100)

    def test_length_zero_rejected(self):
        fake = FakeSocket(struct.pack("!I", 0))
        with self.assertRaises(frame.InvalidFrame):
            frame.read_frame(fake)

    def test_unknown_type_rejected(self):
        body = b"\xff" + b"x"
        fake = FakeSocket(struct.pack("!I", len(body)) + body)
        with self.assertRaises(frame.InvalidFrame):
            frame.read_frame(fake)


class IntegrationTest(unittest.TestCase):
    def test_100_frames_socketpair(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        rng = random.Random(42)
        sent = []
        for i in range(100):
            mtype = list(frame.MsgType)[i % len(frame.MsgType)]
            payload = bytes(
                rng.randrange(256)
                for _ in range(rng.randrange(0, 201))
            )
            sent.append((mtype, payload))
            frame.send_frame(right, mtype, payload)
        for mtype, payload in sent:
            decoded = frame.read_frame(left)
            self.assertEqual(decoded.msg_type, mtype)
            self.assertEqual(decoded.payload, payload)


class JsonHelperTest(unittest.TestCase):
    def test_valid(self):
        raw = frame.encode_json({"text": "hi", "n": 1})
        self.assertEqual(
            frame.decode_json(raw), {"text": "hi", "n": 1}
        )

    def test_broken(self):
        with self.assertRaises(frame.InvalidFrame):
            frame.decode_json(b"{")

    def test_non_object(self):
        with self.assertRaises(frame.InvalidFrame):
            frame.decode_json(b"[1,2]")

    def test_invalid_utf8(self):
        with self.assertRaises(frame.InvalidFrame):
            frame.decode_json(b"\xff\xfe")


if __name__ == "__main__":
    unittest.main()
