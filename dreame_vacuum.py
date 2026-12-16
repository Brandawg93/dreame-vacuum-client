#!/usr/bin/env python3
"""Standalone client for Dreame robot vacuums on the Dreamehome cloud.

Dreamehome vacuums (L40 / X50 class and relatives) have no local control
API. Every read and command goes through Dreame's cloud at
https://{region}.iot.dreame.tech:13267 using the unofficial, reverse
engineered protocol the Dreamehome app speaks. This client implements
that protocol with the Python standard library only:

  - password login (OAuth-style token endpoint, salted MD5 password)
  - device discovery on the account
  - MIoT-style property get/set and actions over the cloud command RPC
  - saved-map fetch just far enough to enumerate rooms (segment IDs and
    names) for room-by-room cleaning; no map rendering

Protocol facts were gathered from public community research, principally
the Tasshack/dreame-vacuum Home Assistant integration (MIT) and the
genericJE/dreame-mocker research notes. This is an original
implementation; no code is copied from those projects.

Credentials live in a JSON config file (default
~/.config/dreame-vacuum/config.json, mode 600). Session tokens are
cached next to it. Nothing secret is ever printed.

Usage:
    dreame_vacuum.py [--config PATH] <command> [args]

Commands (all print one JSON object):
    login-check                  verify login, show account region/uid
    devices                      list vacuums bound to the account
    status                       state, battery, error, cleaning stats
    start | pause | dock | stop  movement commands (never auto-retried)
    suction <quiet|standard|strong|turbo>
    water <low|medium|high>      (refused on self-wash-base models)
    mode <sweep|mop|sweep-mop|mop-after-sweep|customized>
    rooms                        list rooms (segment id + name) from map
    clean-rooms <id-or-name>...  clean specific room(s)
        [--repeat N] [--suction LEVEL] [--water LEVEL]

Exit code 0 on success, 1 on any error (JSON error object on stdout).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

# --------------------------------------------------------------------------
# Protocol constants (public facts about the Dreamehome app protocol).
# The Basic credential identifies the app itself, not any user account.
# --------------------------------------------------------------------------

APP_BASIC_AUTH = "ZHJlYW1lX2FwcHYxOkFQXmR2QHpAU1FZVnhOODg="  # dreame_appv1:...
PASSWORD_SALT = "RAylYC%fmSKp7%Tq"
CLIENT_KEY = b"EETjszu*XI5znHsI"  # AES key for region header; also sign salt
USER_AGENT = "Dreame_Smarthome/2.1.9 (iPhone; iOS 18.4.1; Scale/3.00)"
APP_META = "cv=i_829"
TENANT_ID = "000000"

REGIONS = ("us", "eu", "cn")
DEFAULT_REGION = "us"

PATH_TOKEN = "/dreame-auth/oauth/token"
PATH_DEVICE_LIST = "/dreame-user-iot/iotuserbind/device/listV2"
PATH_SEND_COMMAND = "/dreame-iot-com-10000/device/sendCommand"
PATH_FILE_URL = "/dreame-user-iot/iotfile/getDownloadUrl"

HTTP_TIMEOUT = 15  # seconds, every request
TOKEN_REFRESH_MARGIN = 600  # refresh when under 10 minutes of validity left

DEFAULT_CONFIG = Path.home() / ".config" / "dreame-vacuum" / "config.json"


class DreameError(Exception):
    """Any failure the CLI should report as a JSON error."""


# --------------------------------------------------------------------------
# Minimal AES (FIPS-197) in pure Python.
#
# The stdlib has no AES, and this client must run on a bare home server.
# Only two uses exist: encrypting one short header value (ECB) and
# decrypting a saved-map file (CBC). If pycryptodome happens to be
# installed it is used instead, which matters for large map files.
# --------------------------------------------------------------------------


def _gf_mul(a: int, b: int) -> int:
    """Multiply two GF(2^8) elements modulo the AES polynomial."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return result


def _build_sboxes() -> tuple[list[int], list[int]]:
    # S-box: multiplicative inverse in GF(2^8) (0 maps to 0), then the
    # affine transform s = x ^ rotl(x,1..4) ^ 0x63.
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for x in range(256):
        inv = 0
        if x:
            # x^254 is the inverse of x in GF(2^8).
            inv = 1
            base, exp = x, 254
            while exp:
                if exp & 1:
                    inv = _gf_mul(inv, base)
                base = _gf_mul(base, base)
                exp >>= 1
        s = inv ^ 0x63
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox[x] = s & 0xFF
        inv_sbox[s & 0xFF] = x
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]


class _Aes:
    """AES block cipher for 128/192/256-bit keys, encrypt and decrypt."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24, or 32 bytes")
        self._rounds = len(key) // 4 + 6
        # Key expansion into round keys (list of 16-byte lists).
        words = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        nk = len(words)
        for i in range(nk, 4 * (self._rounds + 1)):
            temp = list(words[i - 1])
            if i % nk == 0:
                temp = [_SBOX[temp[1]] ^ _RCON[i // nk - 1],
                        _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            elif nk > 6 and i % nk == 4:
                temp = [_SBOX[b] for b in temp]
            words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
        self._round_keys = []
        for r in range(self._rounds + 1):
            rk = [0] * 16
            for col in range(4):
                for row in range(4):
                    rk[col * 4 + row] = words[r * 4 + col][row]
            self._round_keys.append(rk)

    @staticmethod
    def _add_round_key(state: list[int], rk: list[int]) -> None:
        for i in range(16):
            state[i] ^= rk[i]

    @staticmethod
    def _shift_rows(state: list[int]) -> list[int]:
        # State is column-major: state[col*4 + row]. Row r rotates left r.
        out = [0] * 16
        for row in range(4):
            for col in range(4):
                out[col * 4 + row] = state[((col + row) % 4) * 4 + row]
        return out

    @staticmethod
    def _inv_shift_rows(state: list[int]) -> list[int]:
        out = [0] * 16
        for row in range(4):
            for col in range(4):
                out[col * 4 + row] = state[((col - row) % 4) * 4 + row]
        return out

    @staticmethod
    def _mix_columns(state: list[int]) -> list[int]:
        out = [0] * 16
        for col in range(4):
            a = state[col * 4:col * 4 + 4]
            out[col * 4 + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            out[col * 4 + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            out[col * 4 + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            out[col * 4 + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
        return out

    @staticmethod
    def _inv_mix_columns(state: list[int]) -> list[int]:
        out = [0] * 16
        for col in range(4):
            a = state[col * 4:col * 4 + 4]
            out[col * 4 + 0] = (_gf_mul(a[0], 14) ^ _gf_mul(a[1], 11)
                                ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9))
            out[col * 4 + 1] = (_gf_mul(a[0], 9) ^ _gf_mul(a[1], 14)
                                ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13))
            out[col * 4 + 2] = (_gf_mul(a[0], 13) ^ _gf_mul(a[1], 9)
                                ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11))
            out[col * 4 + 3] = (_gf_mul(a[0], 11) ^ _gf_mul(a[1], 13)
                                ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14))
        return out

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        state = list(block)
        self._add_round_key(state, self._round_keys[0])
        for rnd in range(1, self._rounds):
            state = [_SBOX[b] for b in state]
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            self._add_round_key(state, self._round_keys[rnd])
        state = [_SBOX[b] for b in state]
        state = self._shift_rows(state)
        self._add_round_key(state, self._round_keys[self._rounds])
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        state = list(block)
        self._add_round_key(state, self._round_keys[self._rounds])
        for rnd in range(self._rounds - 1, 0, -1):
            state = self._inv_shift_rows(state)
            state = [_INV_SBOX[b] for b in state]
            self._add_round_key(state, self._round_keys[rnd])
            state = self._inv_mix_columns(state)
        state = self._inv_shift_rows(state)
        state = [_INV_SBOX[b] for b in state]
        self._add_round_key(state, self._round_keys[0])
        return bytes(state)


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    """AES-ECB encrypt with PKCS7 padding (pycryptodome if available)."""
    try:
        from Crypto.Cipher import AES as _CryptoAES
        return _CryptoAES.new(key, _CryptoAES.MODE_ECB).encrypt(_pkcs7_pad(data))
    except ImportError:
        cipher = _Aes(key)
        padded = _pkcs7_pad(data)
        return b"".join(cipher.encrypt_block(padded[i:i + 16])
                        for i in range(0, len(padded), 16))


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC decrypt; data length must be a multiple of 16.

    No padding removal: map payloads are zlib streams, and zlib ignores
    trailing padding bytes after the stream end... it does not, so the
    caller strips PKCS7 padding when present (see _strip_pkcs7).
    """
    if len(data) % 16:
        raise DreameError("encrypted data is not a multiple of 16 bytes")
    try:
        from Crypto.Cipher import AES as _CryptoAES
        return _CryptoAES.new(key, _CryptoAES.MODE_CBC, iv).decrypt(data)
    except ImportError:
        cipher = _Aes(key)
        out = bytearray()
        prev = iv
        for i in range(0, len(data), 16):
            block = data[i:i + 16]
            plain = cipher.decrypt_block(block)
            out.extend(p ^ q for p, q in zip(plain, prev))
            prev = block
        return bytes(out)


def _strip_pkcs7(data: bytes) -> bytes:
    if data:
        pad_len = data[-1]
        if 1 <= pad_len <= 16 and data.endswith(bytes([pad_len]) * pad_len):
            return data[:-pad_len]
    return data


# --------------------------------------------------------------------------
# Request signing.
#
# API POST bodies carry "sign" and "timestamp" fields. The signature is
# MD5 over a canonical splice of the other fields (sorted key=value
# pairs joined with &, nested objects as key=[...]), followed by the
# millisecond timestamp and the client key. Nested lists are omitted
# from the splice; top-level lists are compact JSON. This mirrors the
# app's behavior exactly, quirks included.
# --------------------------------------------------------------------------


def _splice(obj: dict, top: bool) -> str:
    parts = []
    for key in sorted(obj.keys()):
        value = obj[key]
        if isinstance(value, dict):
            inner = _splice(value, False)
            parts.append(f"{key}=[{inner}]" if inner else f"{key}=]")
        elif isinstance(value, list):
            if top:
                parts.append(key + "=" + json.dumps(
                    value, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False))
        elif isinstance(value, bool):
            parts.append(f"{key}={'true' if value else 'false'}")
        elif value is None:
            parts.append(f"{key}=null")
        elif top:
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value, ensure_ascii=False)}")
    return "&".join(parts)


def sign_params(params: dict, timestamp_ms: int | None = None) -> dict:
    """Return a copy of params with sign/timestamp fields added."""
    if timestamp_ms is None:
        timestamp_ms = int(time.time() * 1000)
    base = _splice(params, True) + str(timestamp_ms) + CLIENT_KEY.decode()
    signed = dict(params)
    signed["sign"] = hashlib.md5(base.encode("utf-8")).hexdigest()
    signed["timestamp"] = timestamp_ms
    return signed


def password_hash(password: str) -> str:
    return hashlib.md5((password + PASSWORD_SALT).encode("utf-8")).hexdigest()


def region_header(region: str, lang: str, country: str) -> str:
    """Dreame-Rlc header: base64 AES-ECB of 'region|lang|country'."""
    raw = f"{region}|{lang}|{country}".encode("utf-8")
    return base64.b64encode(aes_ecb_encrypt(CLIENT_KEY, raw)).decode()


# --------------------------------------------------------------------------
# Config and token cache
# --------------------------------------------------------------------------


def load_config(path: Path) -> dict:
    if not path.exists():
        raise DreameError(
            f"config file not found: {path} "
            "(see README.md for setup; credentials are never taken from chat)")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DreameError(f"cannot read config {path}: {exc}") from exc
    for field in ("username", "password"):
        if not config.get(field):
            raise DreameError(f"config {path} is missing '{field}'")
    region = str(config.get("region", DEFAULT_REGION)).lower()
    if region not in REGIONS:
        raise DreameError(f"config region must be one of {REGIONS}, got {region!r}")
    config["region"] = region
    config.setdefault("country", "US" if region == "us" else region.upper())
    config.setdefault("lang", "en")
    return config


def _write_private_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(payload).encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


# --------------------------------------------------------------------------
# Cloud client
# --------------------------------------------------------------------------


class DreameCloud:
    def __init__(self, config: dict, config_path: Path):
        self._username = config["username"]
        self._password = config["password"]
        self.region = config["region"]
        self.country = config["country"]
        self.lang = config["lang"]
        self._token_path = config_path.with_name("token.json")
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self._expires_at = 0.0
        self.uid: str | None = None
        self._rpc_id = 0
        self._load_cached_token()

    # -- low-level HTTP ----------------------------------------------------

    def _base_url(self) -> str:
        return f"https://{self.region}.iot.dreame.tech:13267"

    def _headers(self, content_type: str, authed: bool = True) -> dict:
        headers = {
            "Authorization": f"Basic {APP_BASIC_AUTH}",
            "Tenant-Id": TENANT_ID,
            "Dreame-Meta": APP_META,
            "Dreame-Rlc": region_header(self.region, self.lang, self.country),
            "User-Agent": USER_AGENT,
            "Content-Type": content_type,
        }
        if authed and self._access_token:
            headers["Dreame-Auth"] = f"bearer {self._access_token}"
        return headers

    def _http(self, method: str, url: str, headers: dict,
              body: bytes | None) -> tuple[int, bytes]:
        request = urllib.request.Request(url, data=body, headers=headers,
                                         method=method)
        try:
            with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise DreameError(f"network error contacting Dreame cloud: {exc}") from exc

    def _post_json(self, path: str, params: dict | None) -> dict:
        """POST a signed JSON body (or an empty body when params is None)."""
        body = None
        if params is not None:
            body = json.dumps(sign_params(params),
                              separators=(",", ":")).encode("utf-8")
        status, content = self._http("POST", self._base_url() + path,
                                     self._headers("application/json"),
                                     body if body is not None else b"")
        return self._parse_response(status, content, path)

    @staticmethod
    def _parse_response(status: int, content: bytes, what: str) -> dict:
        text = content.decode("utf-8", "replace")
        if status != 200:
            raise DreameError(f"{what} failed: HTTP {status}: {text[:300]}")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DreameError(f"{what} returned non-JSON: {text[:300]}") from exc
        if not isinstance(parsed, dict):
            raise DreameError(f"{what} returned unexpected JSON: {text[:300]}")
        return parsed

    # -- auth --------------------------------------------------------------

    def _load_cached_token(self) -> None:
        try:
            cached = json.loads(self._token_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if cached.get("username") != self._username:
            return
        self._access_token = cached.get("access_token")
        self._refresh_token = cached.get("refresh_token")
        self._expires_at = float(cached.get("expires_at", 0))
        self.uid = cached.get("uid")
        if cached.get("region") in REGIONS:
            self.region = cached["region"]
        if cached.get("country"):
            self.country = cached["country"]
        if cached.get("lang"):
            self.lang = cached["lang"]

    def _save_token(self) -> None:
        _write_private_json(self._token_path, {
            "username": self._username,
            "access_token": self._access_token,
            "refresh_token": self._refresh_token,
            "expires_at": self._expires_at,
            "uid": self.uid,
            "region": self.region,
            "country": self.country,
            "lang": self.lang,
        })

    def _token_request(self, form: dict) -> dict:
        body = urllib.parse.urlencode(form).encode("utf-8")
        status, content = self._http(
            "POST", self._base_url() + PATH_TOKEN,
            self._headers("application/x-www-form-urlencoded", authed=False),
            body)
        if status in (400, 401, 403):
            raise DreameError(
                "Dreame login rejected (HTTP %d). Check the username and "
                "password in the config. If the account was created with "
                "Google/Apple sign-in, set a Dreame password in the app "
                "(Settings > Account & Security > Password) first. "
                "Response: %s" % (status, content.decode("utf-8", "replace")[:200]))
        return self._parse_response(status, content, "login")

    def _accept_token(self, payload: dict) -> None:
        self._access_token = payload.get("access_token")
        if not self._access_token:
            # Never echo the reply body here: it can carry a
            # refresh_token, which would leak into the command output.
            # Keys and an error code are enough to diagnose with.
            detail = f"keys: {', '.join(sorted(payload)) or 'none'}"
            code = payload.get("error", payload.get("code"))
            if isinstance(code, (str, int)):
                detail += f"; error/code: {code}"
            raise DreameError(
                f"login response had no access_token ({detail})")
        self._refresh_token = payload.get("refresh_token", self._refresh_token)
        expires_in = payload.get("expires_in")
        self._expires_at = time.time() + float(expires_in) if expires_in else 0.0
        if payload.get("uid") is not None:
            self.uid = str(payload["uid"])
        # Device APIs must use the account's home region, which the token
        # response reports; adopt it so a wrong config region self-heals.
        region = str(payload.get("region", "")).lower()
        if region in REGIONS:
            self.region = region
        if payload.get("country"):
            self.country = str(payload["country"])
        if payload.get("lang"):
            self.lang = str(payload["lang"])
        self._save_token()

    def login(self, force: bool = False) -> None:
        """Ensure a valid access token, refreshing or logging in as needed."""
        if (not force and self._access_token
                and self._expires_at - time.time() > TOKEN_REFRESH_MARGIN):
            return
        if self._refresh_token and not force:
            try:
                payload = self._token_request({
                    "grant_type": "refresh_token",
                    "refresh_token": self._refresh_token,
                })
                self._accept_token(payload)
                return
            except DreameError:
                pass  # fall through to password login
        payload = self._token_request({
            "grant_type": "password",
            "username": self._username,
            "password": password_hash(self._password),
        })
        self._accept_token(payload)

    # -- devices -----------------------------------------------------------

    def list_devices(self) -> list[dict]:
        self.login()
        response = self._post_json(PATH_DEVICE_LIST, None)
        if response.get("code") != 0:
            raise DreameError(f"device list failed: {json.dumps(response)[:300]}")
        records = (response.get("data") or {}).get("page", {}).get("records", [])
        devices = []
        for record in records:
            info = record.get("deviceInfo") or {}
            devices.append({
                "did": str(record.get("did", "")),
                "model": record.get("model", ""),
                "name": record.get("customName") or info.get("displayName", ""),
                "online": bool(record.get("online", True)),
                "shared": not bool(record.get("master", True)),
            })
        return devices

    # -- command RPC ---------------------------------------------------------

    def _rpc(self, did: str, method: str, params) -> dict:
        """Send one MIoT-style RPC to a device through the cloud.

        Returns the result object. Raises DreameError on transport or
        device-level failure. Callers decide about retries: movement
        commands are never retried automatically.
        """
        self.login()
        self._rpc_id += 1
        envelope = {
            "did": str(did),
            "id": self._rpc_id,
            "data": {
                "did": str(did),
                "id": self._rpc_id,
                "method": method,
                "params": params,
            },
        }
        response = self._post_json(PATH_SEND_COMMAND, envelope)
        if response.get("code") not in (0, None):
            msg = response.get("msg") or json.dumps(response)[:300]
            raise DreameError(f"device command failed: {msg}")
        data = response.get("data") or {}
        result = data.get("result")
        if result is None:
            # Known flaky case: success flag with no result payload.
            if data.get("success"):
                return {}
            raise DreameError(f"device command returned no result: "
                              f"{json.dumps(response)[:300]}")
        return result

    def get_properties(self, did: str, props: list[tuple[int, int]]) -> dict:
        """Read MIoT properties; returns {(siid, piid): value}."""
        params = [{"did": str(did), "siid": siid, "piid": piid}
                  for siid, piid in props]
        result = self._rpc(did, "get_properties", params)
        values = {}
        if isinstance(result, list):
            for entry in result:
                if isinstance(entry, dict) and entry.get("code", 0) == 0:
                    values[(entry.get("siid"), entry.get("piid"))] = entry.get("value")
        return values

    @staticmethod
    def _check_write_result(result, what: str) -> None:
        """Fail when a write's per-entry result reports rejection.

        set_properties/action results carry a per-entry "code"; the
        outer cloud response can say success while the device rejected
        the entry (Tasshack checks result[0]["code"] != 0 the same
        way). A missing result is also a failure: the change is
        unconfirmed, not done.
        """
        if result is None or result == {} or result == []:
            raise DreameError(
                f"{what} returned no result from the device; "
                "the change is unconfirmed")
        entries = result if isinstance(result, list) else [result]
        for entry in entries:
            if isinstance(entry, dict):
                code = entry.get("code")
                if code not in (0, None):
                    raise DreameError(
                        f"{what} rejected by the device with code {code}: "
                        f"{json.dumps(entry)[:200]}")

    def set_property(self, did: str, siid: int, piid: int, value) -> dict:
        params = [{"did": str(did), "siid": siid, "piid": piid, "value": value}]
        result = self._rpc(did, "set_properties", params)
        self._check_write_result(result, f"set property {siid}/{piid}")
        return result

    def action(self, did: str, siid: int, aiid: int, params=None) -> dict:
        payload = {"did": str(did), "siid": siid, "aiid": aiid,
                   "in": params if params is not None else []}
        result = self._rpc(did, "action", payload)
        self._check_write_result(result, f"action {siid}/{aiid}")
        return result

    # -- map files -----------------------------------------------------------

    def get_file_url(self, did: str, model: str, filename: str) -> str:
        self.login()
        response = self._post_json(PATH_FILE_URL, {
            "did": str(did),
            "uid": str(self.uid or ""),
            "model": model,
            "filename": filename.lstrip("/"),
            "country": self.country,
        })
        if response.get("code") != 0 or not response.get("data"):
            raise DreameError(f"map download URL request failed: "
                              f"{json.dumps(response)[:300]}")
        return response["data"]

    def download(self, url: str) -> bytes:
        status, content = self._http("GET", url,
                                     {"User-Agent": USER_AGENT}, None)
        if status != 200:
            raise DreameError(f"map download failed: HTTP {status}")
        return content


# --------------------------------------------------------------------------
# Vacuum model: MIoT services/properties/actions and value enums.
# --------------------------------------------------------------------------

# (siid, piid) property addresses
P_STATE = (2, 1)
P_ERROR = (2, 2)
P_BATTERY = (3, 1)
P_CHARGING = (3, 2)
P_STATUS = (4, 1)
P_CLEANING_TIME = (4, 2)
P_CLEANED_AREA = (4, 3)
P_SUCTION = (4, 4)
P_WATER = (4, 5)
P_CLEANING_MODE = (4, 23)  # cleaning mode (low 2 bits); upper bytes pack
# mop-wash area/time (byte 1) and mop humidity (byte 2) on self-wash bases
P_CLEAN_MODE_SETTING = (2, 6)  # companion mode property, different encoding
P_WETNESS_BUCKET = (2, 8)  # mop wetness as a 1-3 bucket (low/medium/high)
# on self-wash-base models; verified on dreame.vacuum.r5025b by stepping
# the Dreamehome app's Mop Wetness slider (1-32) and diffing properties:
# slider 1 -> 1, ~8 -> 2, 16 -> 3, 32 -> 3. Raw 4/5 did not track the
# slider at all, so this property, not 4/5, is the water-level source
# for clean-rooms on self-wash-base models.
P_CUSTOMIZED_CLEANING = (4, 26)  # 1 = per-room customized settings govern
P_SELF_WASH_BASE = (4, 25)  # self-wash-base status; the property exists
# only on models with a mop-washing base (Tasshack SELF_WASH_BASE_STATUS),
# so its presence is the class-wide self-wash detection signal
P_PROGRESS = (4, 63)
P_MAP_LIST = (6, 8)  # saved-map cloud file reference {object_name, md5}

# (siid, aiid) action addresses
A_START = (2, 1)
A_PAUSE = (2, 2)
A_CHARGE = (3, 1)
A_START_CUSTOM = (4, 1)
A_STOP = (4, 2)
A_REQUEST_MAP = (6, 1)

STATUS_SEGMENT_CLEANING = 18  # value for P_STATUS in a custom-clean action

DEVICE_STATES = {
    1: "sweeping", 2: "idle", 3: "paused", 4: "error", 5: "returning",
    6: "charging", 7: "mopping", 8: "drying", 9: "washing",
    10: "returning_to_wash", 11: "mapping", 12: "sweep_and_mop",
    13: "charge_complete", 14: "upgrading", 20: "washing_mop",
    21: "washing_paused", 22: "auto_emptying",
}

TASK_STATUSES = {
    0: "idle", 1: "paused", 2: "cleaning", 3: "returning", 4: "partial_cleaning",
    5: "follow_wall", 6: "charging", 12: "error", 14: "sleeping",
    18: "segment_cleaning", 19: "zone_cleaning", 20: "spot_cleaning",
    21: "fast_mapping",
}

CHARGING_STATES = {1: "charging", 2: "not_charging", 3: "completed",
                   5: "returning_to_charge"}

SUCTION_LEVELS = {"quiet": 0, "standard": 1, "strong": 2, "turbo": 3}
WATER_LEVELS = {"low": 1, "medium": 2, "high": 3}
# Cleaning-mode encodings verified on dreame.vacuum.r5025b (L40 Ultra
# Gen 2) by toggling each mode in the Dreamehome app and diffing
# properties. Tasshack's internal enum is 0=sweep, 1=mop, 2=sweep-mop,
# 3=mop-after-sweep, but on mop-pad-lifting models it swaps raw 0 and
# 2 when writing property 4/23, which produces exactly the device-side
# values below: 0=sweep-mop, 2=sweep. Selecting a mode in the app
# writes both properties and clears the customized flag (4/26);
# selecting Customize sets 4/26=1 and leaves the mode properties
# untouched.
CLEANING_MODES = {"sweep-mop": 0, "mop": 1, "sweep": 2, "mop-after-sweep": 3}
CLEAN_MODE_SETTING_VALUES = {"sweep": 1, "mop": 2, "sweep-mop": 3,
                             "mop-after-sweep": 4}


def split_cleaning_mode_value(value: int) -> list[int]:
    """Split a packed 4/23 value into [mode, byte1, byte2].

    On self-wash-base models 4/23 packs more than the mode: byte 1 is
    the mop-wash (self-clean) area/time and byte 2 is the mop humidity
    (Tasshack's split_group_value/combine_group_value handle the same
    packing). Mode writes must preserve bytes 1-2.
    """
    return [value & 0x3, (value >> 8) & 0xFF, (value >> 16) & 0xFF]


def combine_cleaning_mode_value(parts: list[int]) -> int:
    """Reassemble a packed 4/23 value from split_cleaning_mode_value."""
    return (parts[2] << 16) | (parts[1] << 8) | parts[0]


# Models known to have a self-washing base (mop pads are washed at the
# dock). Tasshack never writes property 4/5 (water volume) on these
# models - set_water_volume returns False - because mop water there is
# set through the wetness level (property 2/8) instead. A
# 4/5 write reads back fine but may never reach the mop, so this client
# refuses water writes on self-wash-base models until that is verified
# on real hardware. Detection is NOT limited to this list: any model
# exposing property 4/25 counts as a self-wash base (see
# Vacuum.has_self_wash_base); this list is the fallback for models
# whose 4/25 read is unavailable. Water reads still work but are
# marked unverified on self-wash bases (see parse_status).
SELF_WASH_BASE_MODELS = {
    "dreame.vacuum.r5025b",  # L40 Ultra Gen 2 (verified hardware)
    "dreame.vacuum.r2492j",  # L40 Ultra
    "dreame.vacuum.r2449a",  # X40 Ultra
    "dreame.vacuum.r2532a",  # X50 Ultra
}

# Error codes, from Tasshack's DreameVacuumErrorCode (types.py).
# Unknown codes are reported numerically, never guessed.
ERROR_CODES = {
    0: "no_error", 1: "drop", 2: "cliff", 3: "bumper", 4: "gesture",
    5: "bumper_repeat", 6: "drop_repeat", 7: "optical_flow", 8: "dust_box",
    9: "tank", 10: "waterbox_empty", 11: "box_full", 12: "brush",
    13: "side_brush", 14: "fan", 15: "left_wheel", 16: "right_wheel",
    17: "turn_suffocate", 18: "forward_suffocate", 19: "charger_get",
    20: "battery_low", 21: "charge_fault", 22: "battery_percentage",
    23: "heart", 24: "camera_occlusion",
    25: "move", 26: "flow_shielding", 27: "infrared_shielding",
    28: "charge_no_electric", 29: "battery_fault", 30: "fan_speed_error",
    31: "leftwhell_speed", 32: "rightwhell_speed", 33: "bmi055_acce",
    34: "bmi055_gyro", 35: "xv7001", 36: "left_magnet", 37: "right_magnet",
    38: "flow_error", 39: "infrared_fault", 40: "camera_fault",
    41: "strong_magnet", 42: "water_pump", 43: "rtc", 44: "auto_key_trig",
    45: "p3v3", 46: "camera_idle", 47: "blocked", 48: "lds_error",
    49: "lds_bumper", 50: "water_pump_2", 51: "filter_blocked",
    54: "edge", 55: "carpet", 56: "laser", 57: "edge_2", 58: "ultrasonic",
    59: "no_go_zone", 61: "route", 62: "route_2", 63: "blocked_2",
    64: "blocked_3", 65: "restricted", 66: "restricted_2",
    67: "restricted_3", 68: "remove_mop", 69: "mop_removed",
    70: "mop_removed_2", 71: "mop_pad_stop_rotate",
    72: "mop_pad_stop_rotate_2", 74: "mop_install_failed",
    75: "low_battery_turn_off", 76: "dirty_tank_not_installed",
    78: "robot_in_hidden_room", 79: "lds_failed_to_lift",
    80: "robot_stuck", 81: "robot_stuck_repeat", 82: "slippery_floor",
    84: "unknown_error", 85: "check_mop_install",
    86: "dirty_water_tank_full", 88: "retractable_leg_stuck",
    89: "internal_error", 90: "robot_stuck_2", 91: "robot_stuck_on_tables",
    92: "robot_stuck_on_passage", 93: "robot_stuck_on_threshold",
    94: "robot_stuck_on_low_lying_area", 95: "robot_stuck_on_ramp",
    96: "robot_stuck_on_obstacle", 97: "robot_stuck_on_pet",
    98: "robot_stuck_on_slippery_surface", 99: "robot_stuck_on_carpet",
    101: "bin_full", 102: "bin_open", 103: "bin_open_2", 104: "bin_full_2",
    105: "water_tank", 106: "dirty_water_tank", 107: "water_tank_dry",
    108: "dirty_water_tank_2", 109: "dirty_water_tank_blocked",
    110: "dirty_water_tank_pump", 111: "mop_pad", 112: "wet_mop_pad",
    114: "clean_mop_pad", 116: "clean_tank_level",
    117: "station_disconnected", 118: "dirty_tank_level",
    119: "washboard_level", 120: "no_mop_in_station", 121: "dust_bag_full",
    122: "unknown_warning", 123: "self_test_failed",
    124: "washboard_not_working", 125: "drainage_failed",
    126: "mop_not_detected", 127: "mop_holder_error", 128: "dock_error",
    129: "wash_failed", 200: "robot_stuck_on_curtain",
    201: "edge_mop_stop_rotate", 202: "edge_mop_detached",
    203: "chassis_lift_malfunction", 207: "internal_error_2",
    209: "mop_cover_error", 210: "roller_mop_error",
    212: "robotic_arm_stopped", 213: "onboard_water_tank_empty",
    214: "onboard_dirty_water_tank_full", 215: "mop_not_installed",
    217: "lds_error_2", 218: "roller_mop_error_2",
    222: "fluffing_roller_error", 223: "mop_cover_error_2",
    224: "mop_cover_error_3",
}


def _name_for(table: dict, code) -> str:
    if code is None:
        return "unknown"
    return table.get(code, f"unknown_{code}")


def _reverse(table: dict, code) -> str | None:
    for name, value in table.items():
        if value == code:
            return name
    return None


STATUS_PROPS = [P_STATE, P_ERROR, P_BATTERY, P_CHARGING, P_STATUS,
                P_CLEANING_TIME, P_CLEANED_AREA, P_SUCTION, P_WATER,
                P_CLEANING_MODE, P_CLEAN_MODE_SETTING,
                P_CUSTOMIZED_CLEANING, P_SELF_WASH_BASE, P_PROGRESS]


def parse_status(values: dict) -> dict:
    """Turn raw {(siid, piid): value} properties into a status dict."""
    state = values.get(P_STATE)
    error = values.get(P_ERROR)
    result = {
        "state": _name_for(DEVICE_STATES, state),
        "state_code": state,
        "task_status": _name_for(TASK_STATUSES, values.get(P_STATUS)),
        "battery_percent": values.get(P_BATTERY),
        "charging": _name_for(CHARGING_STATES, values.get(P_CHARGING)),
        "error": _name_for(ERROR_CODES, error) if error else None,
        "error_code": error,
        "cleaning_time_min": values.get(P_CLEANING_TIME),
        "cleaned_area_m2": values.get(P_CLEANED_AREA),
        "suction": _reverse(SUCTION_LEVELS, values.get(P_SUCTION)),
        "water": _reverse(WATER_LEVELS, values.get(P_WATER)),
        # 4/26=1 means per-room customized settings govern. Otherwise
        # 4/23 carries the mode in its low 2 bits; on self-wash-base
        # models the upper bytes pack the mop-wash area/time (byte 1)
        # and mop humidity (byte 2) - see split_cleaning_mode_value.
        "cleaning_mode": (
            "customized" if values.get(P_CUSTOMIZED_CLEANING) == 1
            else _reverse(
                CLEANING_MODES,
                values.get(P_CLEANING_MODE) & 0x3
                if isinstance(values.get(P_CLEANING_MODE), int)
                else None)),
        "progress_percent": values.get(P_PROGRESS),
    }
    if P_SELF_WASH_BASE in values:
        # Self-wash base detected (4/25 present): mop water there is
        # not governed by 4/5, so the water read-back above may not
        # reflect what actually reaches the mop. Report the level as
        # unverified instead of as a trusted value.
        result["self_wash_base"] = True
        result["water"] = None
        result["water_unverified"] = True
    return result


# --------------------------------------------------------------------------
# Saved-map parsing, only far enough to enumerate rooms.
#
# Map payload pipeline: URL-safe base64 text, optionally AES-256-CBC
# encrypted (key = first 32 hex chars of SHA256 of the per-map key that
# travels with the object name; IV is a per-model 16-character string),
# then zlib. The inflated bytes are a 27-byte little-endian header
# (width at offset 19, height at 21), width*height pixel bytes, and a
# trailing JSON object whose "seg_inf" maps segment IDs to room info
# (name is base64 UTF-8). Pixel data is not interpreted.
# --------------------------------------------------------------------------

MAP_HEADER_SIZE = 27


def decode_map_payload(raw_text: str, map_iv: str | None) -> dict:
    """Decode a map payload string into its trailing JSON object."""
    text = raw_text.strip()
    key = None
    if "," in text:
        text, key = text.split(",", 1)
    normalized = text.replace("_", "/").replace("-", "+")
    normalized += "=" * (-len(normalized) % 4)
    try:
        data = base64.b64decode(normalized)
    except (ValueError, base64.binascii.Error) as exc:
        raise DreameError(f"map payload is not valid base64: {exc}") from exc
    if key:
        if not map_iv:
            raise DreameError(
                "this model's saved map is encrypted and needs a per-model "
                "IV to read room names. Set \"map_iv\" (16 characters) in "
                "the config, or clean rooms by numeric segment ID if you "
                "know them. See README.md.")
        aes_key = hashlib.sha256(key.encode()).hexdigest()[:32].encode()
        iv = map_iv.encode()
        if len(iv) != 16:
            raise DreameError("config map_iv must be exactly 16 characters")
        data = _strip_pkcs7(aes_cbc_decrypt(aes_key, iv, data))
    try:
        inflated = zlib.decompress(data)
    except zlib.error as exc:
        raise DreameError(
            f"map payload did not decompress (wrong map_iv?): {exc}") from exc
    if len(inflated) < MAP_HEADER_SIZE:
        raise DreameError("map payload too short after decompression")
    width = int.from_bytes(inflated[19:21], "little")
    height = int.from_bytes(inflated[21:23], "little")
    json_start = MAP_HEADER_SIZE + width * height
    if json_start >= len(inflated):
        raise DreameError("map payload has no room metadata section")
    try:
        return json.loads(inflated[json_start:].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DreameError(f"map room metadata is not valid JSON: {exc}") from exc


# Preset room types stored in seg_inf when a room is renamed from the
# app's catalogue; the app displays the type label as the room name.
# (Catalogue as documented by the dreame-vacuum project.)
ROOM_TYPES = {
    0: "Room", 1: "Living Room", 2: "Primary Bedroom", 3: "Study",
    4: "Kitchen", 5: "Dining Hall", 6: "Bathroom", 7: "Balcony",
    8: "Corridor", 9: "Utility Room", 10: "Closet", 11: "Meeting Room",
    15: "Secondary Bedroom",
}


def parse_rooms(map_json: dict) -> list[dict]:
    """Extract [{id, name, type, index}] from map JSON seg_inf."""
    seg_inf = map_json.get("seg_inf") or {}
    rooms = []
    for seg_id, info in seg_inf.items():
        if not isinstance(info, dict):
            continue
        name = None
        raw_name = info.get("name")
        if raw_name:
            try:
                name = base64.b64decode(raw_name).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                name = None
        rooms.append({
            "id": int(seg_id),
            # Preset renames store only a type code; unnamed rooms store
            # nothing and the app displays "Room N".
            "name": name
                    or (ROOM_TYPES.get(info.get("type"))
                        if info.get("type") else None)
                    or f"Room {int(seg_id)}",
            "type": info.get("type"),
            "index": info.get("index"),
        })
    rooms.sort(key=lambda room: (room["index"] is None, room["index"], room["id"]))
    # Duplicate names (two preset-type bathrooms, say) get numbered in
    # order, as Tasshack names them ("Bathroom", "Bathroom 2"), so a
    # name always identifies exactly one room.
    seen: dict[str, int] = {}
    for room in rooms:
        count = seen.get(room["name"], 0) + 1
        seen[room["name"]] = count
        if count > 1:
            room["name"] = f"{room['name']} {count}"
    return rooms


def build_segment_clean_payload(segment_ids: list[int], repeat: int,
                                suction: int, water: int) -> str:
    """JSON string for the custom-clean action's cleaning-properties param.

    Each select row is [segment_id, repeat, suction, water, order]. The
    order field is 1 for every row: newer devices reject other values.
    """
    selects = [[seg_id, max(1, repeat), suction, water, 1]
               for seg_id in segment_ids]
    return json.dumps({"selects": selects}, separators=(",", ":"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


class Vacuum:
    """One vacuum on the account, resolved from config or discovery."""

    def __init__(self, cloud: DreameCloud, config: dict):
        self.cloud = cloud
        self.config = config
        self.did: str | None = None
        self.model: str = ""
        self.name: str = ""

    def resolve(self) -> None:
        devices = self.cloud.list_devices()
        vacuums = [d for d in devices if "vacuum" in d["model"]] or devices
        wanted = str(self.config.get("did", "")).strip()
        if wanted:
            match = [d for d in devices if d["did"] == wanted]
            if not match:
                raise DreameError(
                    f"configured did {wanted} is not on this account; "
                    f"run 'devices' to see what is")
            chosen = match[0]
        elif len(vacuums) == 1:
            chosen = vacuums[0]
        elif not vacuums:
            raise DreameError(
                "no devices on this account. If the vacuum was shared to "
                "this account, check the share was accepted in the app.")
        else:
            listing = ", ".join(f"{d['name'] or d['model']} (did {d['did']})"
                                for d in vacuums)
            raise DreameError(
                f"multiple vacuums on this account: {listing}. "
                "Set \"did\" in the config to pick one.")
        self.did = chosen["did"]
        self.model = chosen["model"]
        self.name = chosen["name"]

    def cleaning_mode_write_value(self, mode_key: str) -> int:
        """4/23 value for a mode write, preserving the packed bytes.

        Reads the current 4/23 first and keeps bytes 1-2 (mop-wash
        area/time and mop humidity on self-wash-base models), changing
        only the low mode bits. Refuses when the current value cannot
        be read: writing the bare mode value would zero bytes 1-2, so
        no write is made at all in that case.
        """
        current = self.cloud.get_properties(
            self.did, [P_CLEANING_MODE]).get(P_CLEANING_MODE)
        if not isinstance(current, int) or isinstance(current, bool):
            raise DreameError(
                "cannot change the cleaning mode: the vacuum did not "
                "return its current packed cleaning-mode value (4/23), "
                "and writing without it would zero the mop-wash "
                "frequency and mop humidity bytes packed into that "
                "property on self-wash-base models. No changes were "
                "made; try again, and check the vacuum in the "
                "Dreamehome app if it persists.")
        parts = split_cleaning_mode_value(current)
        parts[0] = CLEANING_MODES[mode_key]
        return combine_cleaning_mode_value(parts)

    def set_cleaning_mode(self, mode_key: str) -> dict:
        """Apply a cleaning-mode change, mirroring the app.

        A plain mode writes 4/23 (packed bytes preserved), the
        companion 2/6, and clears the customized flag (4/26);
        "customized" only sets 4/26 and leaves the mode properties
        untouched. The writes are separate RPCs, so a failure partway
        through is reported as a partial change with a fresh status
        read-back, never as a plain success or a bare error.
        """
        if mode_key == "customized":
            self.cloud.set_property(self.did, *P_CUSTOMIZED_CLEANING, 1)
            return {"ok": True, "completed_writes": ["customized flag (4/26)"]}
        _choice(CLEANING_MODES, mode_key, "mode")  # validate
        writes = [
            (P_CLEANING_MODE,
             self.cleaning_mode_write_value(mode_key),
             "cleaning mode (4/23)"),
            (P_CLEAN_MODE_SETTING,
             CLEAN_MODE_SETTING_VALUES[mode_key],
             "clean mode setting (2/6)"),
            (P_CUSTOMIZED_CLEANING, 0, "customized flag (4/26)"),
        ]
        applied = []
        failed_label = None
        try:
            for (siid, piid), value, label in writes:
                failed_label = label
                self.cloud.set_property(self.did, siid, piid, value)
                applied.append(label)
        except DreameError as exc:
            if not applied:
                raise  # nothing changed; the plain error is accurate
            result = {"ok": False, "partial": True,
                      "completed_writes": applied,
                      "failed_write": failed_label,
                      "error": str(exc), "status_after": None}
            try:
                result["status_after"] = self.status()
            except DreameError as status_exc:
                result["verify_error"] = str(status_exc)
            return result
        return {"ok": True, "completed_writes": applied}

    def has_self_wash_base(self) -> bool:
        """Whether this vacuum has a mop self-washing base.

        Two signals, either is enough: the model is in
        SELF_WASH_BASE_MODELS, or the device exposes property 4/25
        (Tasshack's SELF_WASH_BASE_STATUS), which exists only on
        self-wash-base models - that catches variants missing from
        the list, such as other X50 Ultra model strings.
        """
        if self.model in SELF_WASH_BASE_MODELS:
            return True
        if self.cloud is None or not self.did:
            return False
        values = self.cloud.get_properties(self.did, [P_SELF_WASH_BASE])
        return P_SELF_WASH_BASE in values

    def ensure_water_write_supported(self) -> None:
        """Refuse water writes on self-wash-base models (see
        has_self_wash_base): a 4/5 write there may never reach the
        mop, so reporting success would be a false confirmation."""
        if self.has_self_wash_base():
            raise DreameError(
                f"water level writes are not supported on {self.model} "
                "yet: it has a self-wash base, where Tasshack never "
                "writes property 4/5 (mop water is set through the "
                "wetness level (property 2/8) instead), "
                "and 4/5 writes are unverified on this hardware. "
                "Water level reads still work but are marked "
                "unverified on self-wash bases.")

    def segment_clean_suction(self, explicit_level: str | None,
                              current: dict) -> int:
        """Suction value for a clean-rooms selects row.

        An explicit level wins. Without one, the current suction is
        reused; when the status read did not return one, refuse
        instead of silently defaulting to standard.
        """
        if explicit_level:
            return _choice(SUCTION_LEVELS, explicit_level, "suction")
        level = current.get("suction")
        if level in SUCTION_LEVELS:
            return SUCTION_LEVELS[level]
        raise DreameError(
            "cannot read the current suction level, and clean-rooms "
            "will not default it to standard. No clean was started. "
            "Check the vacuum is online and try again, or pass "
            "--suction explicitly.")

    def segment_clean_water(self, explicit_level: str | None,
                            current: dict) -> int:
        """Water value for a clean-rooms selects row.

        An explicit level is refused on self-wash bases, like the
        water command. Without one, the clean keeps the vacuum's
        current setting: on self-wash bases that is the wetness
        bucket (property 2/8, verified on r5025b), because raw 4/5
        does not track the wetness setting there; on other models it
        is the current raw 4/5 value. The selects row always carries
        a water field, and defaulting it to medium would silently
        change the setting, so when the current value cannot be read
        (or is outside 1-3), refuse instead of guessing.
        """
        if explicit_level:
            self.ensure_water_write_supported()
            return _choice(WATER_LEVELS, explicit_level, "water")
        if (current.get("self_wash_base")
                or self.model in SELF_WASH_BASE_MODELS):
            raw = self.cloud.get_properties(
                self.did, [P_WETNESS_BUCKET]).get(P_WETNESS_BUCKET)
            if (isinstance(raw, int) and not isinstance(raw, bool)
                    and raw in WATER_LEVELS.values()):
                return raw
            raise DreameError(
                "cannot read the current mop wetness level "
                "(property 2/8), and clean-rooms will not default "
                "it to medium. No clean was started. Check the "
                "vacuum is online and try again; on this "
                "self-wash-base model --water cannot be used to "
                "override.")
        raw = self.cloud.get_properties(
            self.did, [P_WATER]).get(P_WATER)
        if (isinstance(raw, int) and not isinstance(raw, bool)
                and raw in WATER_LEVELS.values()):
            return raw
        raise DreameError(
            "could not read the vacuum's current water level "
            "(4/5), so no level was guessed for the clean. "
            "Check the vacuum in the Dreamehome app and try "
            "again.")

    def status(self) -> dict:
        values = self.cloud.get_properties(self.did, STATUS_PROPS)
        if not values:
            raise DreameError(
                "vacuum returned no status properties (offline, or the "
                "cloud command timed out without an ack). Try again; if "
                "it persists, check the vacuum in the Dreamehome app.")
        result = {"did": self.did, "model": self.model, "name": self.name}
        result.update(parse_status(values))
        return result

    def _download_map_payload(self, object_name: str) -> str:
        path, _, key = object_name.partition(",")
        url = self.cloud.get_file_url(self.did, self.model, path)
        payload_text = self.cloud.download(url).decode("utf-8", "replace")
        if key and "," not in payload_text:
            payload_text = payload_text.strip() + "," + key
        return payload_text

    def _saved_map_json(self) -> dict | None:
        """Room metadata from the saved map, via the map-list property.

        Property 6/8 points at a cloud file holding
        {"mapstr": [{"id", "name", "angle", "map"}], "curr_id": N}; each
        entry's "map" is a standard map payload whose trailing JSON
        carries seg_inf. Verified on an L40 Ultra Gen 2
        (dreame.vacuum.r5025b), whose REQUEST_MAP action instead returns
        the last clean-log map, which has no seg_inf.
        """
        values = self.cloud.get_properties(self.did, [P_MAP_LIST])
        raw = values.get(P_MAP_LIST)
        if not raw:
            return None
        try:
            info = json.loads(raw) if isinstance(raw, str) else raw
        except json.JSONDecodeError:
            return None
        object_name = info.get("object_name") if isinstance(info, dict) else None
        if not object_name:
            return None
        payload_text = self._download_map_payload(object_name)
        try:
            wrapper = json.loads(payload_text)
        except json.JSONDecodeError:
            wrapper = None
        if isinstance(wrapper, dict) and isinstance(wrapper.get("mapstr"), list):
            entries = [e for e in wrapper["mapstr"]
                       if isinstance(e, dict) and e.get("map")]
            if not entries:
                return None
            curr_id = wrapper.get("curr_id")
            # Map ids and curr_id do not always share a type (int vs
            # string), so compare as strings. When no entry matches,
            # refuse rather than fall back to the first map: listing
            # another floor's rooms would send cleans to the wrong
            # segments.
            entry = next(
                (e for e in entries if str(e.get("id")) == str(curr_id)),
                None)
            if entry is None:
                if curr_id is None and len(entries) == 1:
                    entry = entries[0]
                else:
                    raise DreameError(
                        f"the saved-map list has no map matching the "
                        f"current map id {curr_id!r}; refusing to list "
                        "rooms from a different map. Make the current "
                        "map the active one in the Dreamehome app and "
                        "try again.")
            return decode_map_payload(entry["map"],
                                      self.config.get("map_iv"))
        return decode_map_payload(payload_text, self.config.get("map_iv"))

    def _current_map_json(self) -> dict:
        """Map metadata from the REQUEST_MAP action (current/clean-log map)."""
        frame_info = json.dumps(
            {"req_type": 1, "frame_type": "I", "force_type": 1},
            separators=(",", ":"))
        result = self.cloud.action(self.did, *A_REQUEST_MAP,
                                   [{"piid": 2, "value": frame_info}])
        object_name = None
        inline_map = None
        out = result.get("out") if isinstance(result, dict) else None
        if isinstance(out, list):
            for prop in out:
                if not isinstance(prop, dict):
                    continue
                if prop.get("piid") == 3 and prop.get("value"):
                    object_name = prop["value"]
                elif prop.get("piid") == 1 and prop.get("value"):
                    inline_map = prop["value"]
        if inline_map:
            payload_text = inline_map
        elif object_name:
            payload_text = self._download_map_payload(object_name)
        else:
            raise DreameError(
                "vacuum did not return map data. It needs a saved map "
                "(run a full clean / mapping in the app first), and room "
                "listing only works while a saved map is active.")
        return decode_map_payload(payload_text, self.config.get("map_iv"))

    def rooms(self) -> list[dict]:
        map_json = self._saved_map_json()
        if map_json is not None:
            rooms = parse_rooms(map_json)
            if rooms:
                return rooms
        # Fallback: the current map may still carry segment IDs in its
        # per-room cleaning settings, even without names.
        map_json = self._current_map_json()
        rooms = parse_rooms(map_json)
        if rooms:
            return rooms
        cleanset = map_json.get("cleanset")
        if isinstance(cleanset, str):
            try:
                cleanset = json.loads(cleanset)
            except json.JSONDecodeError:
                cleanset = None
        if isinstance(cleanset, dict) and cleanset:
            return [{"id": int(seg_id), "name": None, "type": None,
                     "index": None}
                    for seg_id in sorted(cleanset, key=lambda s: int(s))]
        raise DreameError(
            "no rooms found in the saved map. Divide the map into rooms "
            "in the Dreamehome app first.")


def _choice(table: dict, value: str, what: str) -> int:
    key = value.strip().lower()
    if key not in table:
        raise DreameError(f"{what} must be one of {sorted(table)}, got {value!r}")
    return table[key]


def run(argv: list[str]) -> dict:
    parser = argparse.ArgumentParser(prog="dreame_vacuum.py",
                                     description=__doc__.splitlines()[0])
    parser.add_argument("--config", default=str(DEFAULT_CONFIG),
                        help="config file path (default %(default)s)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("login-check")
    sub.add_parser("devices")
    sub.add_parser("status")
    for name in ("start", "pause", "dock", "stop"):
        sub.add_parser(name)
    p = sub.add_parser("suction"); p.add_argument("level")
    p = sub.add_parser("water"); p.add_argument("level")
    p = sub.add_parser("mode"); p.add_argument("mode")
    sub.add_parser("rooms")
    p = sub.add_parser("clean-rooms")
    p.add_argument("rooms", nargs="+", help="room names or numeric segment IDs")
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--suction", default=None)
    p.add_argument("--water", default=None)
    args = parser.parse_args(argv)

    config_path = Path(args.config).expanduser()
    config = load_config(config_path)
    cloud = DreameCloud(config, config_path)

    if args.command == "login-check":
        cloud.login(force=True)
        return {"ok": True, "uid": cloud.uid, "region": cloud.region,
                "country": cloud.country}

    if args.command == "devices":
        return {"devices": cloud.list_devices()}

    vacuum = Vacuum(cloud, config)
    vacuum.resolve()

    if args.command == "status":
        return vacuum.status()

    if args.command == "rooms":
        return {"did": vacuum.did, "model": vacuum.model,
                "rooms": vacuum.rooms()}

    if args.command in ("start", "pause", "dock", "stop"):
        action = {"start": A_START, "pause": A_PAUSE,
                  "dock": A_CHARGE, "stop": A_STOP}[args.command]
        # Movement commands are sent exactly once, never auto-retried.
        cloud.action(vacuum.did, *action)
        result = {"ok": True, "command": args.command, "did": vacuum.did}
        try:
            result["status_after"] = vacuum.status()
        except DreameError as exc:
            result["status_after"] = None
            result["verify_error"] = str(exc)
        return result

    if args.command in ("suction", "water", "mode"):
        if args.command == "suction":
            prop, value = P_SUCTION, _choice(SUCTION_LEVELS, args.level, "suction")
        elif args.command == "water":
            vacuum.ensure_water_write_supported()
            prop, value = P_WATER, _choice(WATER_LEVELS, args.level, "water")
        else:
            # The write sequence (packed-byte preservation, partial
            # change reporting) lives in Vacuum.set_cleaning_mode.
            mode_key = args.mode.strip().lower()
            if mode_key != "customized":
                _choice(CLEANING_MODES, mode_key, "mode")  # validate
            outcome = vacuum.set_cleaning_mode(mode_key)
            result = {"ok": outcome["ok"], "command": args.command,
                      "did": vacuum.did}
            if outcome.get("partial"):
                result["partial"] = True
                result["completed_writes"] = outcome["completed_writes"]
                result["failed_write"] = outcome["failed_write"]
                result["error"] = outcome["error"]
                result["status_after"] = outcome["status_after"]
                if outcome.get("verify_error"):
                    result["verify_error"] = outcome["verify_error"]
                return result
            try:
                result["status_after"] = vacuum.status()
            except DreameError as exc:
                result["status_after"] = None
                result["verify_error"] = str(exc)
            return result
        cloud.set_property(vacuum.did, prop[0], prop[1], value)
        result = {"ok": True, "command": args.command, "did": vacuum.did}
        try:
            result["status_after"] = vacuum.status()
        except DreameError as exc:
            result["status_after"] = None
            result["verify_error"] = str(exc)
        return result

    if args.command == "clean-rooms":
        if args.water:
            vacuum.ensure_water_write_supported()
        current = vacuum.status()
        # Both helpers refuse rather than guess when the current
        # level cannot be read: suction never defaults to standard,
        # water never defaults to medium. On self-wash bases the
        # water level comes from the wetness bucket (2/8), not 4/5.
        suction = vacuum.segment_clean_suction(args.suction, current)
        water = vacuum.segment_clean_water(args.water, current)
        wanted_ids = []
        names_needed = []
        for token in args.rooms:
            if token.isdigit():
                wanted_ids.append(int(token))
            else:
                names_needed.append(token)
        resolved = []
        if names_needed:
            rooms = vacuum.rooms()
            by_name = {(r["name"] or "").lower(): r for r in rooms}
            for name in names_needed:
                room = by_name.get(name.lower())
                if room is None:
                    known = ", ".join(r["name"] or str(r["id"]) for r in rooms)
                    raise DreameError(
                        f"no room named {name!r}; known rooms: {known}")
                wanted_ids.append(room["id"])
                resolved.append({"id": room["id"], "name": room["name"]})
        payload = build_segment_clean_payload(wanted_ids, args.repeat,
                                              suction, water)
        cloud.action(vacuum.did, *A_START_CUSTOM, [
            {"piid": P_STATUS[1], "value": STATUS_SEGMENT_CLEANING},
            {"piid": 10, "value": payload},
        ])
        result = {"ok": True, "command": "clean-rooms", "did": vacuum.did,
                  "segment_ids": wanted_ids, "rooms": resolved,
                  "repeat": max(1, args.repeat)}
        try:
            result["status_after"] = vacuum.status()
        except DreameError as exc:
            result["status_after"] = None
            result["verify_error"] = str(exc)
        return result

    raise DreameError(f"unknown command {args.command!r}")


def main(argv: list[str] | None = None) -> int:
    try:
        result = run(argv if argv is not None else sys.argv[1:])
    except DreameError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(result, indent=2))
    # A partial change (e.g. a mode write sequence that stopped
    # partway) is a failure exit even though it returns a result body.
    return 1 if result.get("partial") else 0


if __name__ == "__main__":
    sys.exit(main())
