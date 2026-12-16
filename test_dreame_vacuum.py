#!/usr/bin/env python3
"""Unit tests for dreame_vacuum.py. No network, no real credentials.

Run: python3 -m unittest test_dreame_vacuum -v
"""

import base64
import hashlib
import json
import tempfile
import unittest
import zlib
from pathlib import Path

import dreame_vacuum as dv


class TestAes(unittest.TestCase):
    def test_fips197_aes128(self):
        cipher = dv._Aes(bytes(range(16)))
        block = bytes.fromhex("00112233445566778899aabbccddeeff")
        encrypted = cipher.encrypt_block(block)
        self.assertEqual(encrypted.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(cipher.decrypt_block(encrypted), block)

    def test_fips197_aes256(self):
        cipher = dv._Aes(bytes(range(32)))
        block = bytes.fromhex("00112233445566778899aabbccddeeff")
        encrypted = cipher.encrypt_block(block)
        self.assertEqual(encrypted.hex(), "8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(cipher.decrypt_block(encrypted), block)

    def test_ecb_encrypt_pads(self):
        out = dv.aes_ecb_encrypt(dv.CLIENT_KEY, b"us|en|US")
        self.assertEqual(len(out), 16)
        cipher = dv._Aes(dv.CLIENT_KEY)
        self.assertEqual(dv._strip_pkcs7(cipher.decrypt_block(out)), b"us|en|US")

    def test_cbc_decrypt_round_trip(self):
        key = bytes(range(32))
        iv = b"0123456789abcdef"
        plain = dv._pkcs7_pad(b"hello dreame map payload, hello!")
        cipher = dv._Aes(key)
        encrypted = b""
        prev = iv
        for i in range(0, len(plain), 16):
            block = bytes(p ^ q for p, q in zip(plain[i:i + 16], prev))
            prev = cipher.encrypt_block(block)
            encrypted += prev
        self.assertEqual(dv._strip_pkcs7(dv.aes_cbc_decrypt(key, iv, encrypted)),
                         b"hello dreame map payload, hello!")

    def test_cbc_rejects_ragged_input(self):
        with self.assertRaises(dv.DreameError):
            dv.aes_cbc_decrypt(bytes(32), bytes(16), b"short")


class TestSigningAndAuthHelpers(unittest.TestCase):
    def test_password_hash_uses_salt(self):
        expected = hashlib.md5(b"hunter2RAylYC%fmSKp7%Tq").hexdigest()
        self.assertEqual(dv.password_hash("hunter2"), expected)

    def test_region_header_round_trip(self):
        header = dv.region_header("us", "en", "US")
        cipher = dv._Aes(dv.CLIENT_KEY)
        plain = dv._strip_pkcs7(cipher.decrypt_block(base64.b64decode(header)))
        self.assertEqual(plain, b"us|en|US")

    def test_splice_top_level(self):
        params = {"did": "123", "id": 7, "data": {"method": "action",
                                                  "params": {"siid": 2}}}
        # Nested dict splices recursively; nested scalar values are JSON.
        self.assertEqual(
            dv._splice(params, True),
            'data=[method="action"&params=[siid=2]]&did=123&id=7')

    def test_splice_quirks(self):
        # Nested lists are omitted; booleans/null/top-level lists splice
        # in app-specific forms.
        params = {"a": True, "b": None, "c": [1, 2],
                  "d": {"e": [3], "f": "x"}}
        self.assertEqual(dv._splice(params, True),
                         'a=true&b=null&c=[1,2]&d=[f="x"]')

    def test_sign_params(self):
        signed = dv.sign_params({"did": "123"}, timestamp_ms=1700000000000)
        base = "did=123" + "1700000000000" + dv.CLIENT_KEY.decode()
        self.assertEqual(signed["sign"],
                         hashlib.md5(base.encode()).hexdigest())
        self.assertEqual(signed["timestamp"], 1700000000000)
        self.assertEqual(signed["did"], "123")


class TestStatusParsing(unittest.TestCase):
    def test_parse_status(self):
        values = {
            dv.P_STATE: 6, dv.P_ERROR: 0, dv.P_BATTERY: 87,
            dv.P_CHARGING: 1, dv.P_STATUS: 6, dv.P_CLEANING_TIME: 42,
            dv.P_CLEANED_AREA: 31, dv.P_SUCTION: 2, dv.P_WATER: 3,
            # 4/23=0 is sweep-mop in the r5025b-verified encoding.
            dv.P_CLEANING_MODE: 0, dv.P_CUSTOMIZED_CLEANING: 0,
            dv.P_PROGRESS: 55,
        }
        status = dv.parse_status(values)
        self.assertEqual(status["state"], "charging")
        self.assertEqual(status["battery_percent"], 87)
        self.assertEqual(status["error"], None)
        self.assertEqual(status["suction"], "strong")
        self.assertEqual(status["water"], "high")
        self.assertEqual(status["cleaning_mode"], "sweep-mop")
        self.assertEqual(status["progress_percent"], 55)

    def test_parse_status_unknown_codes_stay_numeric(self):
        status = dv.parse_status({dv.P_STATE: 99, dv.P_ERROR: 555})
        self.assertEqual(status["state"], "unknown_99")
        self.assertEqual(status["error"], "unknown_555")
        self.assertIsNone(status["battery_percent"])


def make_map_payload(seg_inf, key=None, iv=None):
    """Build a synthetic saved-map payload string like the cloud serves."""
    width, height = 4, 3
    header = bytearray(27)
    header[19:21] = width.to_bytes(2, "little")
    header[21:23] = height.to_bytes(2, "little")
    pixels = bytes(width * height)
    trailer = json.dumps({"seg_inf": seg_inf}).encode()
    compressed = zlib.compress(bytes(header) + pixels + trailer)
    if key:
        aes_key = hashlib.sha256(key.encode()).hexdigest()[:32].encode()
        cipher = dv._Aes(aes_key)
        padded = dv._pkcs7_pad(compressed)
        encrypted = b""
        prev = iv.encode()
        for i in range(0, len(padded), 16):
            block = bytes(p ^ q for p, q in zip(padded[i:i + 16], prev))
            prev = cipher.encrypt_block(block)
            encrypted += prev
        text = base64.urlsafe_b64encode(encrypted).decode()
        return text + "," + key
    return base64.urlsafe_b64encode(compressed).decode()


SEG_INF = {
    "1": {"nei_id": [2], "type": 1, "index": 0, "roomID": 100,
          "name": base64.b64encode("Kitchen".encode()).decode()},
    "2": {"nei_id": [1], "type": 2, "index": 1, "roomID": 101,
          "name": base64.b64encode("Living Room".encode()).decode()},
    "3": {"type": 0, "index": 2},
}


class TestMapParsing(unittest.TestCase):
    def test_decode_unencrypted_map_and_rooms(self):
        payload = make_map_payload(SEG_INF)
        rooms = dv.parse_rooms(dv.decode_map_payload(payload, None))
        self.assertEqual([r["id"] for r in rooms], [1, 2, 3])
        self.assertEqual(rooms[0]["name"], "Kitchen")
        self.assertEqual(rooms[1]["name"], "Living Room")
        self.assertEqual(rooms[2]["name"], "Room 3")  # app default name

    def test_decode_encrypted_map(self):
        payload = make_map_payload(SEG_INF, key="mapkey123",
                                   iv="0123456789abcdef")
        rooms = dv.parse_rooms(
            dv.decode_map_payload(payload, "0123456789abcdef"))
        self.assertEqual(rooms[0]["name"], "Kitchen")

    def test_encrypted_map_without_iv_explains(self):
        payload = make_map_payload(SEG_INF, key="mapkey123",
                                   iv="0123456789abcdef")
        with self.assertRaisesRegex(dv.DreameError, "map_iv"):
            dv.decode_map_payload(payload, None)

    def test_wrong_iv_fails_clearly(self):
        payload = make_map_payload(SEG_INF, key="mapkey123",
                                   iv="0123456789abcdef")
        with self.assertRaises(dv.DreameError):
            dv.decode_map_payload(payload, "fedcba9876543210")

    def test_segment_clean_payload(self):
        payload = dv.build_segment_clean_payload([1, 2], repeat=2,
                                                 suction=3, water=1)
        self.assertEqual(payload, '{"selects":[[1,2,3,1,1],[2,2,3,1,1]]}')


class FakeTransport:
    """Captures requests, returns canned responses by URL suffix."""

    def __init__(self, responses):
        self.responses = responses  # list of (url_suffix, status, dict)
        self.requests = []

    def __call__(self, method, url, headers, body):
        self.requests.append({"method": method, "url": url,
                              "headers": headers, "body": body})
        for suffix, status, payload in self.responses:
            if url.endswith(suffix):
                return status, json.dumps(payload).encode()
        raise AssertionError(f"unexpected request {method} {url}")


TOKEN_RESPONSE = {
    "access_token": "tok-abc", "refresh_token": "ref-def",
    "expires_in": 86400, "uid": "4242", "region": "us",
    "country": "US", "lang": "en",
}

DEVICE_LIST_RESPONSE = {
    "code": 0,
    "data": {"page": {"records": [
        {"did": "111", "model": "dreame.vacuum.r9999x",
         "customName": "Downstairs", "master": False, "online": True,
         "deviceInfo": {"displayName": "L40 Ultra Gen 2"}},
        {"did": "222", "model": "dreame.humidifier.x1",
         "customName": "", "master": True,
         "deviceInfo": {"displayName": "Humidifier"}},
    ]}},
}


class TestCloudClient(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "config.json"
        self.config = {"username": "user@example.com", "password": "hunter2",
                       "region": "us", "country": "US", "lang": "en"}

    def tearDown(self):
        self.tmp.cleanup()

    def make_cloud(self, responses):
        cloud = dv.DreameCloud(self.config, self.config_path)
        transport = FakeTransport(responses)
        cloud._http = transport
        return cloud, transport

    def test_login_and_device_list(self):
        cloud, transport = self.make_cloud([
            (dv.PATH_TOKEN, 200, TOKEN_RESPONSE),
            (dv.PATH_DEVICE_LIST, 200, DEVICE_LIST_RESPONSE),
        ])
        devices = cloud.list_devices()
        self.assertEqual(len(devices), 2)
        self.assertEqual(devices[0]["name"], "Downstairs")
        self.assertTrue(devices[0]["shared"])
        self.assertEqual(devices[1]["name"], "Humidifier")
        # Login form carries the salted hash, never the raw password.
        login_body = transport.requests[0]["body"].decode()
        self.assertIn("grant_type=password", login_body)
        self.assertIn(dv.password_hash("hunter2"), login_body)
        self.assertNotIn("hunter2", login_body.replace(
            dv.password_hash("hunter2"), ""))
        # Token cache written privately.
        token_file = self.config_path.with_name("token.json")
        self.assertTrue(token_file.exists())
        self.assertEqual(token_file.stat().st_mode & 0o777, 0o600)
        # Device list call is authed and carries the region header.
        headers = transport.requests[1]["headers"]
        self.assertEqual(headers["Dreame-Auth"], "bearer tok-abc")
        self.assertIn("Dreame-Rlc", headers)

    def test_login_rejected(self):
        cloud, _ = self.make_cloud([(dv.PATH_TOKEN, 401, {"code": 401})])
        with self.assertRaisesRegex(dv.DreameError, "login rejected"):
            cloud.login(force=True)

    def test_get_properties_rpc_shape_and_parsing(self):
        rpc_response = {"code": 0, "data": {"result": [
            {"did": "111", "siid": 3, "piid": 1, "value": 87, "code": 0},
            {"did": "111", "siid": 2, "piid": 1, "value": 6, "code": 0},
            {"did": "111", "siid": 4, "piid": 63, "value": None, "code": -1},
        ]}}
        cloud, transport = self.make_cloud([
            (dv.PATH_TOKEN, 200, TOKEN_RESPONSE),
            (dv.PATH_SEND_COMMAND, 200, rpc_response),
        ])
        values = cloud.get_properties("111", [dv.P_BATTERY, dv.P_STATE,
                                              dv.P_PROGRESS])
        self.assertEqual(values, {(3, 1): 87, (2, 1): 6})
        sent = json.loads(transport.requests[1]["body"])
        self.assertEqual(sent["did"], "111")
        self.assertEqual(sent["data"]["method"], "get_properties")
        self.assertEqual(sent["data"]["params"][0],
                         {"did": "111", "siid": 3, "piid": 1})
        self.assertIn("sign", sent)
        self.assertIn("timestamp", sent)

    def test_action_rpc_shape(self):
        cloud, transport = self.make_cloud([
            (dv.PATH_TOKEN, 200, TOKEN_RESPONSE),
            (dv.PATH_SEND_COMMAND, 200, {"code": 0, "data": {"result": {"code": 0}}}),
        ])
        cloud.action("111", *dv.A_START)
        sent = json.loads(transport.requests[1]["body"])
        self.assertEqual(sent["data"]["method"], "action")
        self.assertEqual(sent["data"]["params"],
                         {"did": "111", "siid": 2, "aiid": 1, "in": []})

    def test_device_offline_error(self):
        cloud, _ = self.make_cloud([
            (dv.PATH_TOKEN, 200, TOKEN_RESPONSE),
            (dv.PATH_SEND_COMMAND, 200, {"code": -1, "msg": "device offline"}),
        ])
        with self.assertRaisesRegex(dv.DreameError, "device offline"):
            cloud.action("111", *dv.A_START)

    def test_vacuum_resolution_picks_the_vacuum(self):
        cloud, _ = self.make_cloud([
            (dv.PATH_TOKEN, 200, TOKEN_RESPONSE),
            (dv.PATH_DEVICE_LIST, 200, DEVICE_LIST_RESPONSE),
        ])
        vacuum = dv.Vacuum(cloud, self.config)
        vacuum.resolve()
        self.assertEqual(vacuum.did, "111")
        self.assertEqual(vacuum.model, "dreame.vacuum.r9999x")


class TestErrorCodes(unittest.TestCase):
    def test_codes_25_up_match_tasshack(self):
        # Pinned from Tasshack's DreameVacuumErrorCode.
        status = dv.parse_status({dv.P_ERROR: 25})
        self.assertEqual(status["error"], "move")
        status = dv.parse_status({dv.P_ERROR: 26})
        self.assertEqual(status["error"], "flow_shielding")
        status = dv.parse_status({dv.P_ERROR: 30})
        self.assertEqual(status["error"], "fan_speed_error")
        status = dv.parse_status({dv.P_ERROR: 40})
        self.assertEqual(status["error"], "camera_fault")
        status = dv.parse_status({dv.P_ERROR: 51})
        self.assertEqual(status["error"], "filter_blocked")
        # Codes Tasshack does not define stay numeric, never guessed.
        status = dv.parse_status({dv.P_ERROR: 52})
        self.assertEqual(status["error"], "unknown_52")


class TestPackedCleaningMode(unittest.TestCase):
    def test_split_combine_round_trip(self):
        self.assertEqual(dv.split_cleaning_mode_value(0x1402), [2, 20, 0])
        self.assertEqual(dv.combine_cleaning_mode_value([1, 20, 0]), 0x1401)
        self.assertEqual(
            dv.combine_cleaning_mode_value(
                dv.split_cleaning_mode_value(0x32103)), 0x32103)

    def test_mode_input_is_case_insensitive(self):
        self.assertEqual(dv._choice(dv.CLEANING_MODES, "Sweep", "mode"),
                         dv.CLEANING_MODES["sweep"])
        self.assertEqual(dv._choice(dv.CLEANING_MODES, " MOP ", "mode"),
                         dv.CLEANING_MODES["mop"])


class TestDuplicateRoomNames(unittest.TestCase):
    def test_two_bathrooms_get_numbered(self):
        seg_inf = {
            "4": {"type": 6, "index": 0},
            "7": {"type": 6, "index": 1},
            "5": {"type": 4, "index": 2},
        }
        rooms = dv.parse_rooms({"seg_inf": seg_inf})
        self.assertEqual([r["name"] for r in rooms],
                         ["Bathroom", "Bathroom 2", "Kitchen"])
        self.assertEqual(len({r["name"] for r in rooms}), 3)


class TestWriteResultChecking(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config_path = Path(self.tmp.name) / "config.json"
        self.config = {"username": "user@example.com", "password": "hunter2",
                       "region": "us", "country": "US", "lang": "en"}

    def tearDown(self):
        self.tmp.cleanup()

    def make_cloud(self, rpc_payload):
        cloud = dv.DreameCloud(self.config, self.config_path)
        cloud._http = FakeTransport([
            (dv.PATH_TOKEN, 200, TOKEN_RESPONSE),
            (dv.PATH_SEND_COMMAND, 200, rpc_payload),
        ])
        return cloud

    def test_set_property_rejected_code_fails(self):
        cloud = self.make_cloud({"code": 0, "data": {"result": [
            {"did": "111", "siid": 4, "piid": 4, "code": -1}]}})
        with self.assertRaisesRegex(dv.DreameError, "code -1"):
            cloud.set_property("111", 4, 4, 2)

    def test_action_rejected_code_fails(self):
        cloud = self.make_cloud({"code": 0, "data": {"result": {"code": -1}}})
        with self.assertRaisesRegex(dv.DreameError, "code -1"):
            cloud.action("111", *dv.A_START)

    def test_write_with_no_result_fails(self):
        cloud = self.make_cloud({"code": 0, "data": {"success": True}})
        with self.assertRaisesRegex(dv.DreameError, "unconfirmed"):
            cloud.set_property("111", 4, 4, 2)

    def test_mode_write_preserves_packed_bytes(self):
        # Reviewer's case: status 4/23 is 0x1402 (mode sweep, mop-wash
        # byte 0x14); writing mode mop must produce 0x1401, not 1.
        cloud = self.make_cloud({"code": 0, "data": {"result": [
            {"did": "111", "siid": 4, "piid": 23, "value": 0x1402,
             "code": 0}]}})
        vacuum = dv.Vacuum(cloud, self.config)
        vacuum.did = "111"
        self.assertEqual(vacuum.cleaning_mode_write_value("mop"), 0x1401)
        self.assertEqual(vacuum.cleaning_mode_write_value("sweep"), 0x1402)

    def test_water_write_refused_on_self_wash_base(self):
        vacuum = dv.Vacuum(None, self.config)
        vacuum.model = "dreame.vacuum.r5025b"
        with self.assertRaisesRegex(dv.DreameError, "self-wash base"):
            vacuum.ensure_water_write_supported()
        vacuum.model = "dreame.vacuum.r9999x"
        vacuum.ensure_water_write_supported()  # no raise


class TestConfig(unittest.TestCase):
    def test_missing_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(dv.DreameError, "not found"):
                dv.load_config(Path(tmp) / "nope.json")

    def test_config_defaults_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps(
                {"username": "u", "password": "p", "region": "eu"}))
            config = dv.load_config(path)
            self.assertEqual(config["region"], "eu")
            self.assertEqual(config["country"], "EU")
            path.write_text(json.dumps(
                {"username": "u", "password": "p", "region": "xx"}))
            with self.assertRaises(dv.DreameError):
                dv.load_config(path)


class StubCloud:
    """Minimal cloud stand-in for Vacuum-level tests: canned property
    reads, recorded writes, optional per-property write rejection."""

    def __init__(self, props=None, reject=()):
        self.props = dict(props or {})
        self.reject = set(reject)
        self.writes = []

    def get_properties(self, did, props):
        return {p: self.props[p] for p in props if p in self.props}

    def set_property(self, did, siid, piid, value):
        if (siid, piid) in self.reject:
            raise dv.DreameError(
                f"set property {siid}/{piid} rejected by the device "
                "with code -1")
        self.writes.append((siid, piid, value))
        return [{"code": 0}]


def make_vacuum(cloud, model="dreame.vacuum.r9999x"):
    vacuum = dv.Vacuum(cloud, {"username": "u", "password": "p"})
    vacuum.did = "111"
    vacuum.model = model
    return vacuum


class TestModeWriteSafety(unittest.TestCase):
    def test_mode_refused_without_writes_when_4_23_unreadable(self):
        # The 4/23 read returns nothing (cloud dropped the entry):
        # mode mop must make no writes and fail (the CLI prints
        # "ok": false for the raised error).
        cloud = StubCloud(props={})
        vacuum = make_vacuum(cloud)
        with self.assertRaisesRegex(dv.DreameError, "No changes were made"):
            vacuum.set_cleaning_mode("mop")
        self.assertEqual(cloud.writes, [])

    def test_partial_mode_change_is_reported(self):
        # 4/23 write lands (packed bytes preserved: 0x1402 -> 0x1401),
        # the companion 2/6 write is rejected: the result must report
        # a partial change with a status read-back, not a plain ok.
        cloud = StubCloud(
            props={dv.P_CLEANING_MODE: 0x1402, dv.P_STATE: 2,
                   dv.P_BATTERY: 90},
            reject={dv.P_CLEAN_MODE_SETTING})
        vacuum = make_vacuum(cloud)
        result = vacuum.set_cleaning_mode("mop")
        self.assertFalse(result["ok"])
        self.assertTrue(result["partial"])
        self.assertEqual(result["completed_writes"],
                         ["cleaning mode (4/23)"])
        self.assertEqual(cloud.writes, [(4, 23, 0x1401)])
        self.assertIsNotNone(result["status_after"])
        self.assertEqual(result["status_after"]["battery_percent"], 90)

    def test_full_mode_change_ok(self):
        cloud = StubCloud(props={dv.P_CLEANING_MODE: 0x1402})
        vacuum = make_vacuum(cloud)
        result = vacuum.set_cleaning_mode("sweep")
        self.assertTrue(result["ok"])
        self.assertEqual(cloud.writes, [(4, 23, 0x1402), (2, 6, 1),
                                        (4, 26, 0)])


class TestSelfWashDetection(unittest.TestCase):
    def test_unlisted_model_with_4_25_refuses_water(self):
        # Reviewer's case: an X50 Ultra variant missing from
        # SELF_WASH_BASE_MODELS, detected via property 4/25.
        cloud = StubCloud(props={dv.P_SELF_WASH_BASE: 1})
        vacuum = make_vacuum(cloud, model="dreame.vacuum.r2532h")
        self.assertTrue(vacuum.has_self_wash_base())
        with self.assertRaisesRegex(dv.DreameError, "self-wash base"):
            vacuum.ensure_water_write_supported()
        self.assertEqual(cloud.writes, [])

    def test_listed_model_detected_without_4_25(self):
        # The model list remains a fallback signal when 4/25 cannot
        # be read.
        cloud = StubCloud(props={})
        vacuum = make_vacuum(cloud, model="dreame.vacuum.r5025b")
        self.assertTrue(vacuum.has_self_wash_base())
        with self.assertRaisesRegex(dv.DreameError, "self-wash base"):
            vacuum.ensure_water_write_supported()

    def test_plain_model_allows_water(self):
        cloud = StubCloud(props={})
        vacuum = make_vacuum(cloud)
        self.assertFalse(vacuum.has_self_wash_base())
        vacuum.ensure_water_write_supported()  # no raise

    def test_water_read_marked_unverified_on_self_wash_base(self):
        status = dv.parse_status({dv.P_WATER: 2, dv.P_SELF_WASH_BASE: 1})
        self.assertTrue(status["self_wash_base"])
        self.assertIsNone(status["water"])
        self.assertTrue(status["water_unverified"])
        status = dv.parse_status({dv.P_WATER: 2})
        self.assertEqual(status["water"], "medium")
        self.assertNotIn("water_unverified", status)
        self.assertNotIn("self_wash_base", status)


class TestCleanRoomsLevels(unittest.TestCase):
    def test_suction_keeps_current_not_standard(self):
        vacuum = make_vacuum(StubCloud())
        self.assertEqual(
            vacuum.segment_clean_suction(None, {"suction": "turbo"}), 3)

    def test_suction_unknown_refuses_no_standard_default(self):
        vacuum = make_vacuum(StubCloud())
        with self.assertRaisesRegex(dv.DreameError, "will not default"):
            vacuum.segment_clean_suction(None, {"suction": None})

    def test_suction_explicit_wins_when_current_unknown(self):
        vacuum = make_vacuum(StubCloud())
        self.assertEqual(
            vacuum.segment_clean_suction("quiet", {"suction": None}), 0)

    def test_water_self_wash_uses_wetness_bucket_not_4_5(self):
        # Self-wash base (4/25 present on an unlisted model): the
        # selects-row water level comes from the 2/8 wetness bucket,
        # even though raw 4/5 reads a different value.
        cloud = StubCloud(props={dv.P_SELF_WASH_BASE: 0,
                                 dv.P_WETNESS_BUCKET: 3,
                                 dv.P_WATER: 1})
        vacuum = make_vacuum(cloud, model="dreame.vacuum.r2532h")
        current = dv.parse_status({dv.P_SELF_WASH_BASE: 0})
        self.assertEqual(
            vacuum.segment_clean_water(None, current), 3)

    def test_water_self_wash_unreadable_bucket_refuses_no_writes(self):
        cloud = StubCloud(props={dv.P_SELF_WASH_BASE: 0,
                                 dv.P_WATER: 2})
        vacuum = make_vacuum(cloud, model="dreame.vacuum.r2532h")
        current = dv.parse_status({dv.P_SELF_WASH_BASE: 0})
        with self.assertRaisesRegex(dv.DreameError, "will not default"):
            vacuum.segment_clean_water(None, current)
        self.assertEqual(cloud.writes, [])

    def test_water_self_wash_out_of_range_bucket_refuses(self):
        cloud = StubCloud(props={dv.P_SELF_WASH_BASE: 0,
                                 dv.P_WETNESS_BUCKET: 7})
        vacuum = make_vacuum(cloud, model="dreame.vacuum.r2532h")
        current = dv.parse_status({dv.P_SELF_WASH_BASE: 0})
        with self.assertRaisesRegex(dv.DreameError, "will not default"):
            vacuum.segment_clean_water(None, current)
        self.assertEqual(cloud.writes, [])

    def test_water_explicit_overrides_on_plain_model(self):
        cloud = StubCloud(props={dv.P_WATER: 1})
        vacuum = make_vacuum(cloud)
        self.assertEqual(
            vacuum.segment_clean_water("high", {}), 3)

    def test_water_explicit_refused_on_self_wash(self):
        cloud = StubCloud(props={dv.P_SELF_WASH_BASE: 1})
        vacuum = make_vacuum(cloud, model="dreame.vacuum.r2532h")
        current = dv.parse_status({dv.P_SELF_WASH_BASE: 1})
        with self.assertRaisesRegex(dv.DreameError, "self-wash base"):
            vacuum.segment_clean_water("high", current)
        self.assertEqual(cloud.writes, [])

    def test_water_plain_model_keeps_current_4_5(self):
        cloud = StubCloud(props={dv.P_WATER: 1})  # current: low
        vacuum = make_vacuum(cloud)
        self.assertEqual(vacuum.segment_clean_water(None, {}), 1)

    def test_water_plain_model_unknown_refuses_no_medium_default(self):
        cloud = StubCloud(props={})  # 4/5 absent
        vacuum = make_vacuum(cloud)
        with self.assertRaisesRegex(dv.DreameError, "no level was guessed"):
            vacuum.segment_clean_water(None, {})


class TestLoginErrorNoLeak(unittest.TestCase):
    def test_refresh_token_not_in_login_error(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config_path = Path(tmp.name) / "config.json"
        config = {"username": "user@example.com", "password": "hunter2",
                  "region": "us", "country": "US", "lang": "en"}
        cloud = dv.DreameCloud(config, config_path)
        cloud._http = FakeTransport([
            (dv.PATH_TOKEN, 200, {"refresh_token": "ref-secret-xyz",
                                  "expires_in": 3600}),
        ])
        with self.assertRaises(dv.DreameError) as ctx:
            cloud.login(force=True)
        self.assertNotIn("ref-secret-xyz", str(ctx.exception))
        # Keys are fine to report; values are not.
        self.assertIn("refresh_token", str(ctx.exception))


class MapStubCloud(StubCloud):
    def __init__(self, wrapper):
        super().__init__(props={
            dv.P_MAP_LIST: json.dumps({"object_name": "mapfile"})})
        self.wrapper = wrapper

    def get_file_url(self, did, model, filename):
        return "https://example.invalid/map"

    def download(self, url):
        return json.dumps(self.wrapper).encode()


class TestSavedMapSelection(unittest.TestCase):
    def wrapper(self, curr_id):
        return {"mapstr": [
            {"id": 1, "map": make_map_payload(SEG_INF)},
            {"id": 2, "map": make_map_payload(SEG_INF)},
        ], "curr_id": curr_id}

    def test_curr_id_type_mismatch_still_matches(self):
        # ids are ints, curr_id arrives as a string: compare as strings.
        vacuum = make_vacuum(MapStubCloud(self.wrapper("2")))
        map_json = vacuum._saved_map_json()
        self.assertIn("seg_inf", map_json)

    def test_no_matching_map_refuses(self):
        vacuum = make_vacuum(MapStubCloud(self.wrapper(3)))
        with self.assertRaisesRegex(dv.DreameError, "no map matching"):
            vacuum._saved_map_json()


if __name__ == "__main__":
    unittest.main()
