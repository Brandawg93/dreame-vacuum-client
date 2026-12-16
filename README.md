# Dreame vacuum client — setup

Standalone Python 3 client (standard library only, no pip installs) for
controlling a Dreamehome-account robot vacuum through Dreame's cloud.
See the skill that drives it,
[skills/gadget-dreame-vacuums/SKILL.md](https://github.com/facebookincubator/muse-gadget-sdk/blob/main/skills/gadget-dreame-vacuums/SKILL.md)
in the muse-gadget-sdk repo, for what it can do and its limits. This
file is the one-time setup.

## 1. Create a second Dreame account and share the vacuum to it

Automation logins can invalidate the Dreamehome app session on your
phone. The community-standard fix is a dedicated second account:

1. Create a new Dreame account with a different email address (in the
   Dreamehome app: sign out, register, or use a second phone/browser).
   Set a password for it — password login is required. Accounts created
   with Google/Apple sign-in have no Dreame password until one is set
   under Settings > Account & Security > Password, and email-code login
   reaches a separate identity where shared devices do not appear.
2. Sign back in with your main account. Open the vacuum, go to its
   device settings / sharing, and share the device to the second
   account's email.
3. Accept the share from the second account (app notification or the
   sharing inbox). Confirm the vacuum shows up when signed in as the
   second account.

The second account only needs the shared vacuum. It does not need to be
signed in anywhere else.

## 2. Put credentials on the home server

The client reads `~/.config/dreame-vacuum/config.json` by default
(override with `--config PATH`). Create it on the machine that will run
the client, with owner-only permissions from the start (`umask 077`
first, so the file is never briefly readable by other users):

```sh
umask 077
mkdir -p ~/.config/dreame-vacuum
cat > ~/.config/dreame-vacuum/config.json <<'EOF'
{
  "username": "second-account@example.com",
  "password": "the-second-accounts-password",
  "region": "us",
  "country": "US",
  "lang": "en"
}
EOF
chmod 600 ~/.config/dreame-vacuum/config.json
```

Config fields:

| Field      | Required | Meaning                                                        |
|------------|----------|----------------------------------------------------------------|
| `username` | yes      | Second account's login (email or account ID).                  |
| `password` | yes      | Second account's Dreame password.                              |
| `region`   | no       | `us`, `eu`, or `cn` (default `us`). Corrected from the login response after first login. |
| `country`  | no       | Account country code (default matches region, e.g. `US`).      |
| `lang`     | no       | Language code (default `en`).                                  |
| `did`      | no       | Device ID to target when the account has several vacuums. Get it from the `devices` command. |
| `map_iv`   | no       | 16-character per-model IV for decrypting the saved map, needed on some models to list room names. See "Room names" below. |

Session tokens are cached in `token.json` next to the config, also
mode 600, and refreshed automatically. Delete it to force a fresh
login. Never paste the password or tokens into chat or logs.

Copy `dreame_vacuum.py` to the home server (any directory) and make it
executable, or run it as `python3 dreame_vacuum.py ...`. Python 3.10+
is enough. If pycryptodome happens to be installed it is used for map
decryption speed; it is not required.

## 3. First-run verification

Run these in order. Each prints one JSON object.

```sh
./dreame_vacuum.py login-check   # confirms credentials + region
./dreame_vacuum.py devices       # lists account devices, model strings, dids
./dreame_vacuum.py status        # state, battery, error, settings
./dreame_vacuum.py rooms         # room segment IDs + names from saved map
```

- `login-check` failing with "login rejected": wrong password, or the
  account has no Dreame password set (Google/Apple-linked). Fix in the
  app; do not retry in a loop — Dreame rate-limits password attempts
  and can lock the account.
- `devices` empty: the share was not accepted, or you signed in with
  the wrong account identity (email-code login does this). Use the
  second account's email + password.
- `status` returning "no status properties": the vacuum is offline or
  the cloud command went unacknowledged. Check the vacuum in the app,
  then try once more.
- Note the exact `model` string from `devices` — it identifies the
  vacuum for any future capability questions.

Then, with someone home to watch the vacuum:

```sh
./dreame_vacuum.py start         # then check status_after
./dreame_vacuum.py pause
./dreame_vacuum.py dock
./dreame_vacuum.py suction strong
./dreame_vacuum.py clean-rooms Kitchen
```

Movement commands are sent exactly once and never auto-retried. Every
write command re-reads status and reports it as `status_after`; if that
read fails, the change is reported as unconfirmed rather than assumed.

Cleaning-mode encoding is verified on dreame.vacuum.r5025b (L40 Ultra
Gen 2) only. It matches Tasshack's mapping once its mop-pad-lifting
swap of raw values 0 and 2 is accounted for (device-side 0=sweep-mop,
2=sweep), but it may still vary by model or firmware. Before trusting
`mode` writes on another model, set vacuum-only in the Dreamehome
app and confirm `status` reports `"cleaning_mode": "sweep"`. If it
reports anything else, do not use mode writes on that model.

Water level writes are refused on self-wash-base models: Tasshack
never writes property 4/5 on those models, so a 4/5 write may never
reach the mop. The client refuses rather than report a false success,
until the write is verified on real hardware. Self-wash bases are
detected by property 4/25 (present only on those models), with a
known-model list (L40/X40/X50 class) as a fallback, so unlisted
variants are covered too. Water level reads work on all models, but
on self-wash bases `status` reports the level as unverified
(`"water": null, "water_unverified": true`), since 4/5 does not
govern the mop there.

For `clean-rooms`, suction and water default to the vacuum's current
levels and are never guessed: if the current suction cannot be read,
the clean is refused rather than defaulted to standard, and likewise
water is never defaulted to medium. On self-wash bases the water
level comes from the mop wetness bucket (property 2/8, a 1-3 level
tracking the app's Mop Wetness slider; verified on r5025b, where raw
4/5 did not track the slider at all), and the clean is refused when
that read fails.

## Room names and the map IV

Room IDs and names live inside the vacuum's saved map. The client asks
the vacuum for the map, downloads it from Dreame's cloud, and reads
only the room metadata — no map is rendered or stored.

Some models encrypt the saved map with a per-model 16-character IV in
addition to a per-map key. If `rooms` fails saying the map is
encrypted and needs `map_iv`, room listing by name is unavailable until
that model's IV is known and added to the config. Cleaning by numeric
segment ID (`clean-rooms 1 2`) still works if the IDs are known from
another source. A saved map must exist first: run a full clean or a
mapping run in the Dreamehome app and name the rooms there.

## Commands

```text
login-check                  verify login, show account region/uid
devices                      list devices bound to the account
status                       state, battery, error, cleaning stats
start | pause | dock | stop  movement commands (never auto-retried)
suction <quiet|standard|strong|turbo>
water <low|medium|high>      mop water level (refused on self-wash-base models)
mode <sweep|mop|sweep-mop|mop-after-sweep|customized>
rooms                        list rooms (segment id + name)
clean-rooms <id-or-name>... [--repeat N] [--suction LEVEL] [--water LEVEL]
```

Exit code 0 on success, 1 on error, with a JSON error object either way.

## Tests

```sh
python3 -m unittest test_dreame_vacuum -v
```

No network and no credentials needed: AES vectors, request signing,
status/map parsing fixtures, and the login/device/RPC flows against a
fake transport.
