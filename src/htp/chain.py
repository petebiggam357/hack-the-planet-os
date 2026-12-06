"""Blockchain Forensics & On-Chain DFIR engine (`htp-chain`) for Hack the Planet OS."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__

console = Console()

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

BTC_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
XRPL_BASE58_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3
MAX_UINT256 = (1 << 256) - 1

_KECCAK_ROUND_CONSTANTS: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROTATIONS: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = 0xFFFFFFFFFFFFFFFF

# Official BIP-39 English 2048-word vocabulary for offline DFIR detection.
_BIP39_ENGLISH_RAW = (
    "abandon ability able about above absent absorb abstract absurd abuse access accident account "
    "accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict "
    "address adjust admit adult advance advice aerobic affair afford afraid again age agent agree "
    "ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha "
    "already also alter always amateur amazing among amount amused analyst anchor ancient anger angle "
    "angry animal ankle announce annual another answer antenna antique anxiety any apart apology "
    "appear apple approve april arch arctic area arena argue arm armed armor army around arrange "
    "arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma "
    "athlete atom attack attend attitude attract auction audit august aunt author auto autumn average "
    "avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance "
    "balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean "
    "beauty because become beef before begin behave behind believe below belt bench benefit best "
    "betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame "
    "blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb "
    "bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass "
    "brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother "
    "brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst "
    "bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp "
    "can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo "
    "carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause "
    "caution cave ceiling celery cement census century cereal certain chair chalk champion change "
    "chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney "
    "choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap "
    "clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth "
    "cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color "
    "column combine come comfort comic common company concert conduct confirm congress connect "
    "consider control convince cook cool copper copy coral core corn correct cost cotton couch "
    "country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy "
    "cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise "
    "crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion "
    "custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris "
    "decade december decide decline decorate decrease deer defense define defy degree delay deliver "
    "demand demise denial dentist deny depart depend deposit depth deputy derive describe desert "
    "design desk despair destroy detail detect develop device devote diagram dial diamond diary dice "
    "diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease "
    "dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll "
    "dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream "
    "dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf "
    "dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate "
    "effort egg eight either elbow elder electric elegant element elephant elevator elite else embark "
    "embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy "
    "enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry "
    "envelope episode equal equip era erase erode erosion error erupt escape essay essence estate "
    "eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse "
    "execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose "
    "express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family "
    "famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february "
    "federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film "
    "filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame "
    "flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil "
    "fold follow food foot force forest forget fork fortune forum forward fossil foster found fox "
    "fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny "
    "furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas "
    "gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle "
    "ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue "
    "goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape "
    "grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt "
    "guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk "
    "hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint "
    "hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse "
    "hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt "
    "husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense "
    "immune impact impose improve impulse inch include income increase index indicate indoor industry "
    "infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry "
    "insane insect inside inspire install intact interest into invest invite involve iron island "
    "isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey "
    "joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind "
    "kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake "
    "lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader "
    "leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson "
    "letter level liar liberty library license life lift light like limb limit link lion liquid list "
    "little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love "
    "loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main "
    "major make mammal man manage mandate mango mansion manual maple marble march margin marine "
    "market marriage mask mass master match material math matrix matter maximum maze meadow mean "
    "measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry "
    "mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle "
    "mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey "
    "monster month moon moral more morning mosquito mother motion motor mountain mouse move movie "
    "much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive "
    "name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest "
    "net network neutral never news next nice night noble noise nominee noodle normal north nose "
    "notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure "
    "observe obtain obvious occur ocean october odor off offer office often oil okay old olive "
    "olympic omit once one onion online only open opera opinion oppose option orange orbit orchard "
    "order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven "
    "over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther "
    "paper parade parent park " "par" "rot" " party pass patch path patient patrol pattern pause pave payment "
    "peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet "
    "phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe "
    "pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet "
    "point polar pole police pond pony pool popular portion position possible post potato pottery "
    "poverty powder power practice praise predict prefer prepare present pretty prevent price pride "
    "primary print priority prison private prize problem process produce profit program project "
    "promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin "
    "punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter "
    "question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp "
    "ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall "
    "receive recipe record recycle reduce reflect reform refuse region regret regular reject relax "
    "release relief rely remain remember remind remove render renew rent reopen repair repeat replace "
    "report require rescue resemble resist resource response result retire retreat return reunion "
    "reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple "
    "risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate "
    "rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad "
    "salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan "
    "scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea "
    "search season seat second secret section security seed seek segment select sell seminar senior "
    "sense sentence series service session settle setup seven shadow shaft shallow share shed shell "
    "sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug "
    "shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since "
    "sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep "
    "slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack "
    "snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve "
    "someone song soon sorry sort soul sound soup source south space spare spatial spawn speak "
    "special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport "
    "spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp "
    "stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool "
    "story stove strategy street strike strong struggle student stuff stumble style subject submit "
    "subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply "
    "supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm "
    "swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail "
    "talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term "
    "test text thank that theme then theory there they thing this thought three thrive throw thumb "
    "thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today "
    "toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic "
    "topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic "
    "tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim "
    "trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel "
    "turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware "
    "uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until "
    "unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless "
    "usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle "
    "velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious "
    "victory video view village vintage violin virtual virus visa visit visual vital vivid vocal "
    "voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior "
    "wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird "
    "welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win "
    "window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool "
    "word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young "
    "youth zebra zero zone zoo"
)
_BIP39_WORDLIST: tuple[str, ...] = tuple(_BIP39_ENGLISH_RAW.split())
_BIP39_WORD_SET: frozenset[str] = frozenset(_BIP39_WORDLIST)
_BIP39_INDEX: dict[str, int] = {word: idx for idx, word in enumerate(_BIP39_WORDLIST)}


def _rol64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _KECCAK_ROUND_CONSTANTS:
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(state[x][y], _KECCAK_ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum-compatible Keccak-256 digest in pure Python."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for idx in range(rate // 8):
            state[idx % 5][idx // 5] ^= int.from_bytes(block[idx * 8 : (idx + 1) * 8], "little")
        _keccak_f1600(state)
    return b"".join(state[idx % 5][idx // 5].to_bytes(8, "little") for idx in range(4))


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _base58_decode(text: str, alphabet: str) -> bytes:
    """Decode a Base58 string using the given alphabet, preserving leading zero bytes."""
    index_map = {ch: idx for idx, ch in enumerate(alphabet)}
    num = 0
    for ch in text:
        if ch not in index_map:
            raise ValueError(f"Character {ch!r} not in Base58 alphabet")
        num = num * 58 + index_map[ch]
    pad = 0
    zero_char = alphabet[0]
    for ch in text:
        if ch == zero_char:
            pad += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return (b"\x00" * pad) + raw


def _verify_base58check(text: str, alphabet: str) -> tuple[bool, bytes, str]:
    """Decode and verify a 25-byte Base58Check address using SHA-256d."""
    try:
        decoded = _base58_decode(text, alphabet)
    except ValueError as exc:
        return False, b"", str(exc)
    if len(decoded) < 5:
        return False, decoded, f"Decoded length {len(decoded)} too short for Base58Check"
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = _sha256d(payload)[:4]
    if checksum != expected:
        return False, decoded, "SHA-256d checksum mismatch"
    return True, decoded, "Valid SHA-256d checksum"


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data: list[int], from_bits: int, to_bits: int) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << to_bits) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            return None
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None
    return ret


def _verify_bech32_address(addr: str) -> tuple[bool, int | None, str, str]:
    """Verify BIP-173 Bech32 or BIP-350 Bech32m SegWit/Taproot address."""
    if addr != addr.lower() and addr != addr.upper():
        return False, None, "Bech32", "Mixed-case Bech32 string is invalid"
    lowered = addr.lower()
    sep_pos = lowered.rfind("1")
    if sep_pos < 1 or sep_pos + 7 > len(lowered) or len(lowered) > 90:
        return False, None, "Bech32", "Invalid separator or address length"
    hrp = lowered[:sep_pos]
    data_part = lowered[sep_pos + 1 :]
    if hrp not in ("bc", "tb", "bcrt"):
        return False, None, "Bech32", f"Unsupported Bech32 HRP {hrp!r}"
    if any(ch not in BECH32_CHARSET for ch in data_part):
        return False, None, "Bech32", "Invalid Bech32 character"
    data = [BECH32_CHARSET.index(ch) for ch in data_part]
    spec_const = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    witver = data[0]
    if witver > 16:
        return False, witver, "Bech32", f"Invalid witness version {witver}"
    spec_name = "Bech32" if witver == 0 else "Bech32m"
    if spec_const not in (BECH32_CONST, BECH32M_CONST):
        return False, witver, spec_name, "Bech32 checksum mismatch"
    if witver == 0 and spec_const != BECH32_CONST:
        return False, witver, "Bech32", "Witness v0 must use Bech32 checksum constant"
    if witver != 0 and spec_const != BECH32M_CONST:
        return False, witver, "Bech32m", "Witness v1+ must use Bech32m checksum constant"
    prog = _convert_bits(data[1:-6], 5, 8)
    if prog is None or len(prog) < 2 or len(prog) > 40:
        return False, witver, spec_name, "Invalid witness program encoding"
    if witver == 0 and len(prog) not in (20, 32):
        return False, witver, "Bech32", f"Invalid witness v0 program length {len(prog)}"
    if witver == 1 and len(prog) != 32:
        return False, witver, "Bech32m", f"Invalid Taproot v1 program length {len(prog)}"
    return True, witver, spec_name, f"Valid {spec_name} witness v{witver} ({len(prog)}-byte program)"


def _eip55_checksum(address: str) -> str:
    body = address[2:].lower()
    digest = keccak256(body.encode("ascii")).hex()
    chars = [ch.upper() if int(digest[idx], 16) >= 8 else ch for idx, ch in enumerate(body)]
    return "0x" + "".join(chars)


# ---------------------------------------------------------------------------
# 1. Multi-chain indicator classifier & offline checksum validator
# ---------------------------------------------------------------------------

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_EVM_TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BTC_B58_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{24,35}$")
_BTC_BECH32_RE = re.compile(r"^(?:bc|tb|bcrt)1[A-Za-z0-9]{10,87}$", re.IGNORECASE)
_XRPL_ADDR_RE = re.compile(r"^r[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]{24,35}$")
_SOL_PUBKEY_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_ENS_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+eth$", re.IGNORECASE)


def _classify_token(token: str) -> dict[str, Any] | None:
    if _EVM_TX_RE.match(token):
        return {
            "value": token,
            "chain": "ethereum-evm",
            "indicator_type": "tx_hash",
            "format": "EVM 64-hex Transaction Hash",
            "valid": True,
            "checksum_valid": None,
            "details": "Valid 32-byte 0x-prefixed EVM transaction hash.",
        }

    if _EVM_ADDR_RE.match(token):
        body = token[2:]
        if body.islower() or body.isupper() or body.isdigit():
            case_label = "lowercase" if body.islower() or body.isdigit() else "uppercase"
            return {
                "value": token,
                "chain": "ethereum-evm",
                "indicator_type": "address",
                "format": f"EVM 20-byte Address ({case_label})",
                "valid": True,
                "checksum_valid": None,
                "eip55_address": _eip55_checksum(token),
                "details": f"Valid EVM address syntax ({case_label}, unchecksummed).",
            }
        expected = _eip55_checksum(token)
        chk_ok = token == expected
        return {
            "value": token,
            "chain": "ethereum-evm",
            "indicator_type": "address",
            "format": "EVM 20-byte Address (EIP-55)",
            "valid": chk_ok,
            "checksum_valid": chk_ok,
            "eip55_address": expected,
            "details": "Valid EIP-55 mixed-case checksum." if chk_ok else "Invalid EIP-55 mixed-case checksum.",
        }

    if _HEX64_RE.match(token):
        return {
            "value": token,
            "chain": "multi-chain",
            "indicator_type": "tx_hash",
            "format": "64-hex Transaction Hash (BTC / XRPL / EVM)",
            "valid": True,
            "checksum_valid": None,
            "details": "Valid 32-byte raw 64-hex transaction identifier.",
        }

    if _BTC_BECH32_RE.match(token):
        ok, witver, spec_name, detail = _verify_bech32_address(token)
        if witver == 0:
            fmt = "Bitcoin SegWit v0 (Bech32)"
        elif witver == 1:
            fmt = "Bitcoin Taproot v1 (Bech32m)"
        else:
            fmt = f"Bitcoin {spec_name}"
        return {
            "value": token,
            "chain": "bitcoin",
            "indicator_type": "address_bech32",
            "format": fmt,
            "valid": ok,
            "checksum_valid": ok,
            "details": detail,
        }

    if _XRPL_ADDR_RE.match(token):
        ok, decoded, detail = _verify_base58check(token, XRPL_BASE58_ALPHABET)
        if ok and len(decoded) == 25 and decoded[0] == 0x00:
            return {
                "value": token,
                "chain": "xrpl",
                "indicator_type": "address_classic",
                "format": "XRPL Classic Address (r...)",
                "valid": True,
                "checksum_valid": True,
                "details": "Valid XRPL classic address with verified Base58 + SHA-256d checksum.",
            }
        if len(decoded) != 25 or (decoded and decoded[0] != 0x00) or not ok:
            reason = detail if not ok else f"Unexpected decoded payload length ({len(decoded)}) or prefix"
            return {
                "value": token,
                "chain": "xrpl",
                "indicator_type": "address_classic",
                "format": "XRPL Classic Address (r...)",
                "valid": False,
                "checksum_valid": False,
                "details": f"Invalid XRPL classic address: {reason}.",
            }

    if _BTC_B58_RE.match(token):
        # Check whether an all-1 32-char string is actually Solana System Program (32 zero bytes).
        try:
            sol_candidate = _base58_decode(token, BTC_BASE58_ALPHABET)
        except ValueError:
            sol_candidate = b""
        if len(sol_candidate) == 32:
            return {
                "value": token,
                "chain": "solana",
                "indicator_type": "pubkey_base58",
                "format": "Solana Base58 32-byte Pubkey",
                "valid": True,
                "checksum_valid": None,
                "details": "Valid 32-byte Base58-encoded Solana public key / program ID.",
            }
        ok, decoded, detail = _verify_base58check(token, BTC_BASE58_ALPHABET)
        version = decoded[0] if decoded else None
        fmt = "Bitcoin P2SH (Base58Check)" if token.startswith("3") else "Bitcoin P2PKH (Base58Check)"
        valid_len_and_ver = len(decoded) == 25 and version in (0x00, 0x05)
        is_valid = ok and valid_len_and_ver
        if not ok:
            msg = f"Invalid Bitcoin Base58Check address: {detail}."
        elif not valid_len_and_ver:
            msg = f"Invalid Bitcoin Base58Check payload length ({len(decoded)}) or version."
        else:
            msg = f"Valid {fmt} with verified SHA-256d checksum."
        return {
            "value": token,
            "chain": "bitcoin",
            "indicator_type": "address_base58check",
            "format": fmt,
            "valid": is_valid,
            "checksum_valid": bool(ok),
            "details": msg,
        }

    if _SOL_PUBKEY_RE.match(token):
        try:
            decoded = _base58_decode(token, BTC_BASE58_ALPHABET)
        except ValueError:
            decoded = b""
        if len(decoded) == 32:
            return {
                "value": token,
                "chain": "solana",
                "indicator_type": "pubkey_base58",
                "format": "Solana Base58 32-byte Pubkey",
                "valid": True,
                "checksum_valid": None,
                "details": "Valid 32-byte Base58-encoded Solana public key.",
            }

    if _ENS_RE.match(token):
        return {
            "value": token,
            "chain": "ethereum-evm",
            "indicator_type": "ens_name",
            "format": "Ethereum Name Service (.eth)",
            "valid": True,
            "checksum_valid": None,
            "details": "Valid .eth ENS domain indicator.",
        }

    return None


def classify_blockchain_indicators(text: str | Path) -> dict[str, Any]:
    """Classify multi-chain addresses, tx hashes, and ENS names with offline checksum verification."""
    source_text = text.read_text(encoding="utf-8", errors="ignore") if isinstance(text, Path) else str(text)
    raw_tokens = re.split(r"[\s,;\"'()\[\]{}<>]+", source_text)
    seen: set[str] = set()
    tokens: list[str] = []
    for raw in raw_tokens:
        cleaned = raw.strip()
        if cleaned.endswith(".") and not cleaned.lower().endswith(".eth"):
            cleaned = cleaned.rstrip(".")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            tokens.append(cleaned)

    indicators: list[dict[str, Any]] = []
    unclassified: list[str] = []
    chain_summary: dict[str, int] = {}

    for tok in tokens:
        entry = _classify_token(tok)
        if entry is None:
            unclassified.append(tok)
            continue
        indicators.append(entry)
        chain = entry["chain"]
        chain_summary[chain] = chain_summary.get(chain, 0) + 1

    valid_count = sum(1 for item in indicators if item["valid"])
    invalid_count = len(indicators) - valid_count

    return {
        "version": __version__,
        "read_only": True,
        "total_tokens": len(tokens),
        "matched_count": len(indicators),
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "chain_summary": dict(sorted(chain_summary.items())),
        "indicators": indicators,
        "unclassified": unclassified,
    }


# ---------------------------------------------------------------------------
# 2. Offline transaction graph tracer, taint propagation & flow heuristics
# ---------------------------------------------------------------------------


def _normalize_address(addr: str) -> str:
    stripped = addr.strip()
    if stripped.startswith(("0x", "0X")) and len(stripped) in (42, 66):
        return stripped.lower()
    return stripped


def _parse_timestamp(value: Any) -> tuple[float, str]:
    if isinstance(value, (int, float)):
        ts = float(value)
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        return ts, iso
    raw = str(value or "").strip()
    if not raw:
        return 0.0, ""
    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        ts = float(raw)
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        return ts, iso
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp(), dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return 0.0, raw


def _load_transactions(tx_path: Path) -> list[dict[str, Any]]:
    if not tx_path.exists():
        raise FileNotFoundError(f"Transaction file not found: {tx_path}")
    if tx_path.is_dir():
        raise IsADirectoryError(f"Expected transaction file, got directory: {tx_path}")

    raw_text = tx_path.read_text(encoding="utf-8")
    suffix = tx_path.suffix.lower()
    records: list[dict[str, Any]] = []

    if suffix == ".csv":
        reader = csv.DictReader(raw_text.splitlines())
        records = [dict(row) for row in reader]
    elif suffix == ".jsonl":
        for line in raw_text.splitlines():
            line_s = line.strip()
            if line_s:
                records.append(json.loads(line_s))
    else:
        try:
            loaded = json.loads(raw_text)
            if isinstance(loaded, list):
                records = loaded
            elif isinstance(loaded, dict):
                records = loaded.get("transactions") or loaded.get("txs") or [loaded]
            else:
                raise ValueError("Unsupported JSON transaction container")
        except json.JSONDecodeError:
            lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
            if lines and lines[0].startswith("{"):
                records = [json.loads(ln) for ln in lines]
            else:
                reader = csv.DictReader(raw_text.splitlines())
                records = [dict(row) for row in reader]

    normalized: list[dict[str, Any]] = []
    for idx, rec in enumerate(records):
        src = _normalize_address(str(rec.get("from", "")))
        dst = _normalize_address(str(rec.get("to", "")))
        if not src or not dst:
            continue
        amount = float(rec.get("amount", 0.0) or 0.0)
        asset = str(rec.get("asset", "UNKNOWN") or "UNKNOWN").strip()
        tx_hash = str(rec.get("tx_hash", f"tx-{idx}") or f"tx-{idx}").strip()
        ts_epoch, ts_iso = _parse_timestamp(rec.get("timestamp", ""))
        chain = str(rec.get("chain", "") or "").strip() or "unknown"
        normalized.append(
            {
                "from": src,
                "to": dst,
                "amount": amount,
                "asset": asset,
                "tx_hash": tx_hash,
                "timestamp": ts_iso or str(rec.get("timestamp", "")),
                "ts_epoch": ts_epoch,
                "chain": chain,
            }
        )
    normalized.sort(key=lambda item: (item["ts_epoch"], item["tx_hash"]))
    return normalized


def _load_watchlist(watchlist_path: Path | None) -> dict[str, str]:
    if watchlist_path is None:
        return {}
    if not watchlist_path.exists():
        raise FileNotFoundError(f"Watchlist file not found: {watchlist_path}")
    raw = watchlist_path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    entries: dict[str, str] = {}
    if watchlist_path.suffix.lower() == ".json" or raw.startswith(("[", "{")):
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, str):
                    entries[_normalize_address(item)] = "watchlisted"
                elif isinstance(item, dict) and item.get("address"):
                    entries[_normalize_address(str(item["address"]))] = str(item.get("label") or "watchlisted")
        elif isinstance(parsed, dict):
            for addr, label in parsed.items():
                entries[_normalize_address(str(addr))] = str(label or "watchlisted")
        return entries

    if watchlist_path.suffix.lower() == ".csv" and "address" in raw.splitlines()[0].lower():
        for row in csv.DictReader(raw.splitlines()):
            addr = str(row.get("address", "")).strip()
            if addr:
                entries[_normalize_address(addr)] = str(row.get("label") or "watchlisted")
        return entries

    for line in raw.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        if "," in clean:
            addr_part, label_part = clean.split(",", 1)
            entries[_normalize_address(addr_part)] = label_part.strip() or "watchlisted"
        else:
            for tok in re.split(r"\s+", clean):
                if tok:
                    entries[_normalize_address(tok)] = "watchlisted"
    return entries


def _detect_peel_chains(txs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect sequential peel-chain hops where a dominant continuation output shrinks step-by-step."""
    outgoing_by_addr: dict[str, list[dict[str, Any]]] = {}
    for tx in txs:
        outgoing_by_addr.setdefault(tx["from"], []).append(tx)

    def _peel_candidates(addr: str, min_ts: float, in_amount: float) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
        outs = [t for t in outgoing_by_addr.get(addr, []) if t["ts_epoch"] >= min_ts and t["from"] != t["to"]]
        results: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        for cand in outs:
            amt = cand["amount"]
            if in_amount <= 0 or not (0.55 * in_amount <= amt <= 0.995 * in_amount):
                continue
            siblings = [
                sib
                for sib in outs
                if sib is not cand and abs(sib["ts_epoch"] - cand["ts_epoch"]) <= 3600 and sib["amount"] < amt
            ]
            results.append((cand, siblings))
        return results

    raw_chains: list[list[dict[str, Any]]] = []

    def _dfs(path_txs: list[dict[str, Any]], visited_nodes: set[str]) -> None:
        last_tx = path_txs[-1]
        next_hops = _peel_candidates(last_tx["to"], last_tx["ts_epoch"], last_tx["amount"])
        extended = False
        for nxt, _siblings in next_hops:
            if nxt["to"] not in visited_nodes:
                extended = True
                _dfs(path_txs + [nxt], visited_nodes | {nxt["to"]})
        if not extended and len(path_txs) >= 2:
            raw_chains.append(path_txs)

    for tx in txs:
        if tx["amount"] > 0 and tx["from"] != tx["to"]:
            _dfs([tx], {tx["from"], tx["to"]})

    # Keep only maximal chains not strictly contained inside a longer chain.
    raw_chains.sort(key=len, reverse=True)
    maximal: list[list[dict[str, Any]]] = []
    seen_hashes: list[set[str]] = []
    for chain in raw_chains:
        hashes = {t["tx_hash"] for t in chain}
        if any(hashes.issubset(existing) for existing in seen_hashes):
            continue
        seen_hashes.append(hashes)
        maximal.append(chain)

    formatted: list[dict[str, Any]] = []
    for chain in maximal:
        addresses = [chain[0]["from"]] + [t["to"] for t in chain]
        peel_ratio = round(chain[-1]["amount"] / chain[0]["amount"], 4) if chain[0]["amount"] else 0.0
        formatted.append(
            {
                "hops": len(chain),
                "addresses": addresses,
                "tx_hashes": [t["tx_hash"] for t in chain],
                "start_amount": chain[0]["amount"],
                "end_amount": chain[-1]["amount"],
                "retained_ratio": peel_ratio,
                "asset": chain[0]["asset"],
            }
        )
    return formatted


def _detect_fan_out_bursts(txs: list[dict[str, Any]], window_seconds: int = 3600) -> list[dict[str, Any]]:
    """Detect smurfing / fan-out bursts (>= 3 distinct recipients within a sliding time window)."""
    outgoing: dict[str, list[dict[str, Any]]] = {}
    for tx in txs:
        outgoing.setdefault(tx["from"], []).append(tx)

    bursts: list[dict[str, Any]] = []
    for src, src_txs in sorted(outgoing.items()):
        if len(src_txs) < 3:
            continue
        left = 0
        best_window: list[dict[str, Any]] | None = None
        for right in range(len(src_txs)):
            while src_txs[right]["ts_epoch"] - src_txs[left]["ts_epoch"] > window_seconds:
                left += 1
            window = src_txs[left : right + 1]
            recipients = {t["to"] for t in window if t["to"] != src}
            if len(recipients) >= 3:
                if best_window is None or len(window) > len(best_window):
                    best_window = list(window)
        if best_window is not None:
            recipients = sorted({t["to"] for t in best_window if t["to"] != src})
            bursts.append(
                {
                    "source": src,
                    "recipient_count": len(recipients),
                    "tx_count": len(best_window),
                    "total_amount": round(sum(t["amount"] for t in best_window), 8),
                    "window_seconds": int(best_window[-1]["ts_epoch"] - best_window[0]["ts_epoch"]),
                    "recipients": recipients,
                    "tx_hashes": [t["tx_hash"] for t in best_window],
                }
            )
    return bursts


def _detect_rapid_passthroughs(txs: list[dict[str, Any]], max_delta_seconds: int = 3600) -> list[dict[str, Any]]:
    """Detect addresses receiving and immediately forwarding >= 70% of incoming funds."""
    incoming: dict[str, list[dict[str, Any]]] = {}
    outgoing: dict[str, list[dict[str, Any]]] = {}
    for tx in txs:
        incoming.setdefault(tx["to"], []).append(tx)
        outgoing.setdefault(tx["from"], []).append(tx)

    findings: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for addr in sorted(set(incoming) & set(outgoing)):
        for in_tx in incoming[addr]:
            if in_tx["amount"] <= 0:
                continue
            for out_tx in outgoing[addr]:
                if out_tx["to"] == in_tx["from"]:
                    continue
                if out_tx["asset"] != in_tx["asset"]:
                    continue
                delta = out_tx["ts_epoch"] - in_tx["ts_epoch"]
                if 0 <= delta <= max_delta_seconds and out_tx["amount"] >= 0.70 * in_tx["amount"]:
                    pair = (in_tx["tx_hash"], out_tx["tx_hash"])
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    findings.append(
                        {
                            "address": addr,
                            "from_address": in_tx["from"],
                            "to_address": out_tx["to"],
                            "in_tx": in_tx["tx_hash"],
                            "out_tx": out_tx["tx_hash"],
                            "in_amount": in_tx["amount"],
                            "out_amount": out_tx["amount"],
                            "forwarded_ratio": round(out_tx["amount"] / in_tx["amount"], 4),
                            "delta_seconds": int(delta),
                            "asset": in_tx["asset"],
                        }
                    )
    return findings


def _detect_circular_wash_loops(txs: list[dict[str, Any]], max_length: int = 6) -> list[dict[str, Any]]:
    """Detect simple directed wash-trading / circular fund loops of length 2..max_length."""
    adj: dict[str, list[dict[str, Any]]] = {}
    for tx in txs:
        if tx["from"] != tx["to"]:
            adj.setdefault(tx["from"], []).append(tx)

    canonical_seen: set[tuple[str, ...]] = set()
    loops: list[dict[str, Any]] = []

    def _dfs(start: str, current: str, path_nodes: list[str], path_txs: list[dict[str, Any]]) -> None:
        if len(path_nodes) > max_length:
            return
        for edge in adj.get(current, []):
            nxt = edge["to"]
            if nxt == start and len(path_nodes) >= 2:
                min_idx = min(range(len(path_nodes)), key=lambda i: path_nodes[i])
                rotated = tuple(path_nodes[min_idx:] + path_nodes[:min_idx])
                if rotated not in canonical_seen:
                    canonical_seen.add(rotated)
                    edges = path_txs + [edge]
                    loops.append(
                        {
                            "length": len(path_nodes),
                            "cycle": list(rotated) + [rotated[0]],
                            "tx_hashes": [t["tx_hash"] for t in edges],
                            "min_amount": min(t["amount"] for t in edges),
                            "assets": sorted({t["asset"] for t in edges}),
                        }
                    )
            elif nxt not in path_nodes and nxt > start and len(path_nodes) < max_length:
                _dfs(start, nxt, path_nodes + [nxt], path_txs + [edge])

    for start_node in sorted(adj):
        _dfs(start_node, start_node, [start_node], [])
    return loops


def _short_addr(addr: str) -> str:
    if len(addr) <= 14:
        return addr
    return f"{addr[:8]}..{addr[-4:]}"


def _build_mermaid_flowchart(
    txs: list[dict[str, Any]],
    watchlist: dict[str, str],
    taint_map: dict[str, dict[str, Any]],
) -> str:
    lines = ["flowchart LR"]
    node_ids: dict[str, str] = {}
    for tx in txs:
        for addr in (tx["from"], tx["to"]):
            if addr not in node_ids:
                node_ids[addr] = f"N{len(node_ids) + 1}"

    for addr, nid in node_ids.items():
        short = _short_addr(addr)
        if addr in watchlist:
            tag = f" [WATCHLIST: {watchlist[addr]}]"
        elif addr in taint_map:
            tag = f" [TAINT-{taint_map[addr]['hop']}HOP]"
        else:
            tag = ""
        lines.append(f'    {nid}["{short}{tag}"]')

    for tx in txs[:80]:
        src_id = node_ids[tx["from"]]
        dst_id = node_ids[tx["to"]]
        lines.append(f'    {src_id} -->|"{tx["amount"]:g} {tx["asset"]}"| {dst_id}')

    return "\n".join(lines)


def trace_transaction_graph(
    tx_path: str | Path,
    watchlist_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build an offline fund-flow graph, compute flow metrics, detect anomalies, and propagate taint."""
    tx_file = Path(tx_path)
    wl_file = Path(watchlist_path) if watchlist_path is not None else None

    txs = _load_transactions(tx_file)
    watchlist = _load_watchlist(wl_file)

    addresses: dict[str, dict[str, Any]] = {}
    neighbors: dict[str, set[str]] = {}
    for tx in txs:
        for addr in (tx["from"], tx["to"]):
            if addr not in addresses:
                addresses[addr] = {
                    "address": addr,
                    "inflow_total": 0.0,
                    "outflow_total": 0.0,
                    "net_flow": 0.0,
                    "tx_in_count": 0,
                    "tx_out_count": 0,
                    "inflow_by_asset": {},
                    "outflow_by_asset": {},
                    "watchlisted": addr in watchlist,
                    "watchlist_label": watchlist.get(addr),
                    "taint_hop": 0 if addr in watchlist else None,
                }
            neighbors.setdefault(addr, set())

        src_rec = addresses[tx["from"]]
        dst_rec = addresses[tx["to"]]
        amt = tx["amount"]
        asset = tx["asset"]

        src_rec["outflow_total"] += amt
        src_rec["tx_out_count"] += 1
        src_rec["outflow_by_asset"][asset] = round(src_rec["outflow_by_asset"].get(asset, 0.0) + amt, 8)

        dst_rec["inflow_total"] += amt
        dst_rec["tx_in_count"] += 1
        dst_rec["inflow_by_asset"][asset] = round(dst_rec["inflow_by_asset"].get(asset, 0.0) + amt, 8)

        neighbors[tx["from"]].add(tx["to"])
        neighbors[tx["to"]].add(tx["from"])

    for rec in addresses.values():
        rec["inflow_total"] = round(rec["inflow_total"], 8)
        rec["outflow_total"] = round(rec["outflow_total"], 8)
        rec["net_flow"] = round(rec["inflow_total"] - rec["outflow_total"], 8)

    # Watchlist hits (hop 0) + 1-hop & 2-hop taint propagation.
    watchlist_hits: list[dict[str, Any]] = []
    hit_addrs: set[str] = set()
    for tx in txs:
        matched_roles: list[str] = []
        if tx["from"] in watchlist:
            matched_roles.append(f"from:{tx['from']}")
            hit_addrs.add(tx["from"])
        if tx["to"] in watchlist:
            matched_roles.append(f"to:{tx['to']}")
            hit_addrs.add(tx["to"])
        if matched_roles:
            watchlist_hits.append(
                {
                    "tx_hash": tx["tx_hash"],
                    "from": tx["from"],
                    "to": tx["to"],
                    "amount": tx["amount"],
                    "asset": tx["asset"],
                    "matched": matched_roles,
                }
            )

    taint_map: dict[str, dict[str, Any]] = {}
    hop1_addrs: set[str] = set()
    for src_hit in sorted(hit_addrs):
        for nbr in sorted(neighbors.get(src_hit, set())):
            if nbr not in hit_addrs and nbr not in taint_map:
                hop1_addrs.add(nbr)
                taint_map[nbr] = {"address": nbr, "hop": 1, "source": src_hit, "via": src_hit}
                addresses[nbr]["taint_hop"] = 1

    hop2_addrs: set[str] = set()
    for mid in sorted(hop1_addrs):
        for nbr in sorted(neighbors.get(mid, set())):
            if nbr not in hit_addrs and nbr not in hop1_addrs and nbr not in taint_map:
                hop2_addrs.add(nbr)
                taint_map[nbr] = {
                    "address": nbr,
                    "hop": 2,
                    "source": taint_map[mid]["source"],
                    "via": mid,
                }
                addresses[nbr]["taint_hop"] = 2

    peel_chains = _detect_peel_chains(txs)
    fan_out_bursts = _detect_fan_out_bursts(txs)
    rapid_passthroughs = _detect_rapid_passthroughs(txs)
    circular_wash_loops = _detect_circular_wash_loops(txs)

    if watchlist_hits or circular_wash_loops:
        risk_level = "CRITICAL" if (watchlist_hits and (peel_chains or rapid_passthroughs or fan_out_bursts)) else "HIGH"
    elif peel_chains or rapid_passthroughs or fan_out_bursts:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    mermaid = _build_mermaid_flowchart(txs, watchlist, taint_map)

    return {
        "version": __version__,
        "read_only": True,
        "tx_file": str(tx_file),
        "watchlist_file": str(wl_file) if wl_file else None,
        "transaction_count": len(txs),
        "address_count": len(addresses),
        "risk_level": risk_level,
        "addresses": sorted(addresses.values(), key=lambda a: (-(a["inflow_total"] + a["outflow_total"]), a["address"])),
        "patterns": {
            "peel_chains": peel_chains,
            "fan_out_bursts": fan_out_bursts,
            "rapid_passthroughs": rapid_passthroughs,
            "circular_wash_loops": circular_wash_loops,
        },
        "watchlist_hits": watchlist_hits,
        "taint_propagation": {
            "hop_0_addresses": sorted(hit_addrs),
            "hop_1_addresses": sorted(hop1_addrs),
            "hop_2_addresses": sorted(hop2_addrs),
            "tainted_nodes": sorted(taint_map.values(), key=lambda x: (x["hop"], x["address"])),
        },
        "mermaid_flowchart": mermaid,
    }


# ---------------------------------------------------------------------------
# 3. Offline EVM 4-byte calldata decoder & drainer risk detector
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CalldataSelector:
    selector: str
    name: str
    signature: str
    standard: str
    arg_specs: tuple[tuple[str, str], ...]


KNOWN_SELECTORS: dict[str, CalldataSelector] = {
    "0x095ea7b3": CalldataSelector(
        selector="0x095ea7b3",
        name="approve",
        signature="approve(address,uint256)",
        standard="ERC-20 / ERC-721",
        arg_specs=(("spender", "address"), ("amount", "uint256")),
    ),
    "0xa9059cbb": CalldataSelector(
        selector="0xa9059cbb",
        name="transfer",
        signature="transfer(address,uint256)",
        standard="ERC-20",
        arg_specs=(("recipient", "address"), ("amount", "uint256")),
    ),
    "0x23b872dd": CalldataSelector(
        selector="0x23b872dd",
        name="transferFrom",
        signature="transferFrom(address,address,uint256)",
        standard="ERC-20 / ERC-721",
        arg_specs=(("sender", "address"), ("recipient", "address"), ("amount_or_tokenId", "uint256")),
    ),
    "0xa22cb465": CalldataSelector(
        selector="0xa22cb465",
        name="setApprovalForAll",
        signature="setApprovalForAll(address,bool)",
        standard="ERC-721 / ERC-1155",
        arg_specs=(("operator", "address"), ("approved", "bool")),
    ),
    "0x3659cfe6": CalldataSelector(
        selector="0x3659cfe6",
        name="upgradeTo",
        signature="upgradeTo(address)",
        standard="UUPS / Transparent Proxy",
        arg_specs=(("newImplementation", "address"),),
    ),
    "0x4f1ef286": CalldataSelector(
        selector="0x4f1ef286",
        name="upgradeToAndCall",
        signature="upgradeToAndCall(address,bytes)",
        standard="UUPS / Transparent Proxy",
        arg_specs=(("newImplementation", "address"), ("data_offset", "uint256")),
    ),
    "0x42842e0e": CalldataSelector(
        selector="0x42842e0e",
        name="safeTransferFrom",
        signature="safeTransferFrom(address,address,uint256)",
        standard="ERC-721",
        arg_specs=(("from", "address"), ("to", "address"), ("tokenId", "uint256")),
    ),
    "0xb88d4fde": CalldataSelector(
        selector="0xb88d4fde",
        name="safeTransferFrom",
        signature="safeTransferFrom(address,address,uint256,bytes)",
        standard="ERC-721",
        arg_specs=(("from", "address"), ("to", "address"), ("tokenId", "uint256"), ("data_offset", "uint256")),
    ),
    "0xf242432a": CalldataSelector(
        selector="0xf242432a",
        name="safeTransferFrom",
        signature="safeTransferFrom(address,address,uint256,uint256,bytes)",
        standard="ERC-1155",
        arg_specs=(
            ("from", "address"),
            ("to", "address"),
            ("id", "uint256"),
            ("value", "uint256"),
            ("data_offset", "uint256"),
        ),
    ),
    "0xd0e30db0": CalldataSelector(
        selector="0xd0e30db0",
        name="deposit",
        signature="deposit()",
        standard="WETH / Vault",
        arg_specs=(),
    ),
    "0x2e1a7d4d": CalldataSelector(
        selector="0x2e1a7d4d",
        name="withdraw",
        signature="withdraw(uint256)",
        standard="WETH / Vault",
        arg_specs=(("wad", "uint256"),),
    ),
}


def _decode_abi_word(word_hex: str, arg_type: str) -> tuple[Any, str | None]:
    if arg_type == "address":
        dirty_prefix = word_hex[:24] != ("0" * 24)
        addr = _eip55_checksum("0x" + word_hex[24:])
        note = "Non-zero upper 12 bytes in address word" if dirty_prefix else None
        return addr, note
    if arg_type == "bool":
        val = int(word_hex, 16)
        note = f"Non-canonical boolean word value ({val})" if val not in (0, 1) else None
        return bool(val), note
    val = int(word_hex, 16)
    return val, None


def decode_evm_calldata(hex_data: str) -> dict[str, Any]:
    """Decode EVM transaction calldata offline, unpack 32-byte ABI words, and flag drainer risks."""
    cleaned = re.sub(r"\s+", "", hex_data.strip())
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) < 8:
        raise ValueError("EVM calldata must contain at least a 4-byte (8-hex) function selector.")
    if len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise ValueError("EVM calldata must be valid even-length hexadecimal.")

    cleaned = cleaned.lower()
    selector = "0x" + cleaned[:8]
    arg_hex = cleaned[8:]
    words = [arg_hex[i : i + 64] for i in range(0, len(arg_hex), 64) if arg_hex[i : i + 64]]

    spec = KNOWN_SELECTORS.get(selector)
    params: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    drainer_risk = False
    risk_level = "CLEAN"

    if spec is not None:
        for idx, (arg_name, arg_type) in enumerate(spec.arg_specs):
            if idx >= len(words):
                findings.append(
                    {
                        "rule_id": "HTP-CHAIN-ABI-001",
                        "severity": "MEDIUM",
                        "title": "Truncated ABI parameter payload",
                        "description": f"Expected word {idx} ({arg_name}: {arg_type}) is missing from calldata.",
                    }
                )
                break
            word = words[idx]
            if len(word) < 64:
                findings.append(
                    {
                        "rule_id": "HTP-CHAIN-ABI-002",
                        "severity": "MEDIUM",
                        "title": "Short 32-byte ABI word",
                        "description": f"Parameter {arg_name} has {len(word) // 2} bytes instead of 32 bytes.",
                    }
                )
                params.append({"name": arg_name, "type": arg_type, "value": "0x" + word, "raw_word": "0x" + word})
                continue
            decoded_val, note = _decode_abi_word(word, arg_type)
            param_entry: dict[str, Any] = {
                "name": arg_name,
                "type": arg_type,
                "value": decoded_val,
                "raw_word": "0x" + word,
            }
            if note:
                param_entry["warning"] = note
            params.append(param_entry)

        if spec.name == "approve" and len(params) >= 2 and isinstance(params[1]["value"], int):
            amount = params[1]["value"]
            if amount == MAX_UINT256 or amount >= (1 << 255):
                drainer_risk = True
                risk_level = "CRITICAL"
                findings.append(
                    {
                        "rule_id": "HTP-CHAIN-DRAIN-001",
                        "severity": "CRITICAL",
                        "title": "Unlimited ERC-20 approve drainer risk (2^256-1 / near-max)",
                        "description": (
                            f"Spender {params[0]['value']} receives unlimited token allowance ({amount}). "
                            "Malicious or compromised contracts can drain the full wallet balance."
                        ),
                    }
                )
            elif amount == 0:
                findings.append(
                    {
                        "rule_id": "HTP-CHAIN-INFO-001",
                        "severity": "LOW",
                        "title": "ERC-20 allowance revocation (amount = 0)",
                        "description": f"Revokes token approval for spender {params[0]['value']}.",
                    }
                )
                risk_level = "LOW"
            else:
                risk_level = "LOW"

        elif spec.name == "setApprovalForAll" and len(params) >= 2:
            if params[1]["value"] is True:
                drainer_risk = True
                risk_level = "CRITICAL"
                findings.append(
                    {
                        "rule_id": "HTP-CHAIN-DRAIN-002",
                        "severity": "CRITICAL",
                        "title": "NFT setApprovalForAll(..., true) full-collection drainer risk",
                        "description": (
                            f"Operator {params[0]['value']} is granted unrestricted control over all "
                            "ERC-721/ERC-1155 tokens owned by the caller."
                        ),
                    }
                )
            else:
                risk_level = "LOW"

        elif spec.name in ("upgradeTo", "upgradeToAndCall"):
            risk_level = "HIGH"
            findings.append(
                {
                    "rule_id": "HTP-CHAIN-PROXY-001",
                    "severity": "HIGH",
                    "title": "Proxy implementation upgrade call",
                    "description": (
                        f"Changes proxy logic contract to {params[0]['value'] if params else 'unknown'}. "
                        "Verify timelock/multisig governance and implementation bytecode."
                    ),
                }
            )
    else:
        for idx, word in enumerate(words):
            params.append({"name": f"word_{idx}", "type": "bytes32", "value": "0x" + word, "raw_word": "0x" + word})

    return {
        "version": __version__,
        "read_only": True,
        "selector": selector,
        "known_selector": spec is not None,
        "function_name": spec.name if spec else "unknown",
        "signature": spec.signature if spec else None,
        "standard": spec.standard if spec else "Unknown",
        "word_count": len(words),
        "words": ["0x" + w for w in words],
        "params": params,
        "drainer_risk": drainer_risk,
        "risk_level": risk_level,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 4. Offline static Solidity smart-contract & rug-pull scanner
# ---------------------------------------------------------------------------


def _strip_solidity_comments(source: str) -> list[str]:
    """Strip // and /* */ comments while preserving exact 1-based line numbers."""
    result_chars: list[str] = []
    i = 0
    n = len(source)
    in_line = False
    in_block = False
    in_string: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
                result_chars.append("\n")
            else:
                result_chars.append(" ")
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                result_chars.extend([" ", " "])
                i += 2
            elif ch == "\n":
                result_chars.append("\n")
                i += 1
            else:
                result_chars.append(" ")
                i += 1
            continue
        if in_string:
            result_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                result_chars.append(source[i + 1])
                i += 2
                continue
            if ch == in_string:
                in_string = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_string = ch
            result_chars.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            result_chars.extend([" ", " "])
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            result_chars.extend([" ", " "])
            i += 2
            continue
        result_chars.append(ch)
        i += 1

    return "".join(result_chars).splitlines()


_SOL_CALL_VALUE_RE = re.compile(r"\.call\s*\{\s*value\s*:|\.call\.value\s*\(")
_SOL_TX_ORIGIN_RE = re.compile(r"\btx\.origin\b")
_SOL_DELEGATECALL_RE = re.compile(r"\.delegatecall\s*(?:\{|\()")
_SOL_SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
_SOL_LOW_LEVEL_CALL_RE = re.compile(r"\.(?:call|delegatecall|staticcall|send)\s*(?:\{[^}]*\})?\s*\(")
_SOL_CALL_HANDLED_RE = re.compile(
    r"(?:\(\s*bool\b|\bbool\s+[A-Za-z_][A-Za-z0-9_]*\s*=|\brequire\s*\(|\bif\s*\(|\bassert\s*\(|=)"
)
_SOL_STATE_WRITE_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?\s*(?:\+=|-=|=[^=])")
_SOL_MINT_HOOK_RE = re.compile(r"\bfunction\s+[A-Za-z0-9_]*mint[A-Za-z0-9_]*\s*\(|\b_mint\s*\(", re.IGNORECASE)
_SOL_BLACKLIST_HOOK_RE = re.compile(
    r"\b(?:blacklist|isBlacklisted|_blacklisted|blacklisted|freezeAccount|isFrozen|bots)\b",
    re.IGNORECASE,
)
_SOL_FEE_HOOK_RE = re.compile(
    r"\bfunction\s+(?:set|update|change)[A-Za-z0-9_]*(?:Fee|Tax|MaxTx)[A-Za-z0-9_]*\s*\(|\b(?:_taxFee|sellFee|buyFee|transferFee)\s*=",
    re.IGNORECASE,
)
_SOL_TIMESTAMP_RAND_RE = re.compile(r"\b(?:block\.timestamp|now|block\.difficulty|block\.prevrandao|blockhash)\b")
_SOL_RAND_CONTEXT_RE = re.compile(r"(?:%|keccak256|abi\.encodePacked|random|rand|winner|lottery|seed)", re.IGNORECASE)


def _scan_solidity_file(sol_path: Path, display_name: str) -> list[dict[str, Any]]:
    raw_text = sol_path.read_text(encoding="utf-8", errors="ignore")
    orig_lines = raw_text.splitlines()
    code_lines = _strip_solidity_comments(raw_text)
    findings: list[dict[str, Any]] = []

    def _add(
        rule_id: str,
        severity: str,
        category: str,
        title: str,
        line_no: int,
        description: str,
        remediation: str,
    ) -> None:
        snippet = orig_lines[line_no - 1].strip() if 1 <= line_no <= len(orig_lines) else ""
        findings.append(
            {
                "rule_id": rule_id,
                "severity": severity,
                "category": category,
                "title": title,
                "file": display_name,
                "line": line_no,
                "snippet": snippet[:180],
                "description": description,
                "remediation": remediation,
            }
        )

    for idx, line in enumerate(code_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        if _SOL_CALL_VALUE_RE.search(stripped):
            lookahead = "\n".join(code_lines[idx : min(len(code_lines), idx + 8)])
            cei_violation = bool(_SOL_STATE_WRITE_RE.search(lookahead))
            _add(
                "HTP-SOL-001",
                "CRITICAL" if cei_violation else "HIGH",
                "reentrancy",
                "External .call{value:...} reentrancy surface"
                + (" (post-call state update)" if cei_violation else ""),
                idx,
                "External ETH transfer via low-level .call{value:...} forwards execution control to the recipient.",
                "Apply Checks-Effects-Interactions (update balances before external calls) and add ReentrancyGuard.",
            )

        if _SOL_TX_ORIGIN_RE.search(stripped):
            _add(
                "HTP-SOL-002",
                "HIGH",
                "authentication",
                "tx.origin authentication misuse",
                idx,
                "Using tx.origin for authorization enables phishing/relayed contract call bypasses.",
                "Replace tx.origin checks with msg.sender and explicit role/ownership validation.",
            )

        if _SOL_DELEGATECALL_RE.search(stripped):
            _add(
                "HTP-SOL-003",
                "HIGH",
                "proxy-storage",
                "Dangerous delegatecall execution",
                idx,
                "delegatecall executes target code in the caller's storage context; untrusted targets allow total takeover.",
                "Restrict delegatecall targets to immutable/timelocked implementations with matching storage layouts.",
            )

        if _SOL_SELFDESTRUCT_RE.search(stripped):
            _add(
                "HTP-SOL-004",
                "CRITICAL",
                "lifecycle",
                "Destructive selfdestruct instruction",
                idx,
                "selfdestruct can forcibly destroy contract code/balance or drain funds if access control fails.",
                "Remove selfdestruct (deprecated post-Dencun EIP-6780) and replace with explicit pause/withdraw logic.",
            )

        if _SOL_LOW_LEVEL_CALL_RE.search(stripped) and not _SOL_CALL_HANDLED_RE.search(stripped):
            _add(
                "HTP-SOL-005",
                "HIGH",
                "unchecked-return",
                "Unchecked low-level call return value",
                idx,
                "Low-level call/send return status is ignored, causing silent transfer or execution failures.",
                "Capture `(bool ok, ) = ...` and enforce `require(ok, ...)` on every low-level call.",
            )

        if _SOL_MINT_HOOK_RE.search(stripped):
            _add(
                "HTP-SOL-006",
                "MEDIUM",
                "rug-pull-mint",
                "Privileged or unbounded token minting hook",
                idx,
                "Minting function or _mint() call detected; verify hard supply caps and immutable access controls.",
                "Enforce a max totalSupply cap or renounce mint authority after initial token distribution.",
            )

        if _SOL_BLACKLIST_HOOK_RE.search(stripped):
            _add(
                "HTP-SOL-007",
                "HIGH",
                "rug-pull-honeypot",
                "Address blacklist / freeze honeypot hook",
                idx,
                "Blacklist or freeze mechanism can prevent holders from transferring or selling tokens.",
                "Remove arbitrary transfer blacklists or document regulated compliance hooks with multi-sig timelocks.",
            )

        if _SOL_FEE_HOOK_RE.search(stripped):
            _add(
                "HTP-SOL-008",
                "HIGH",
                "rug-pull-fee",
                "Mutable transfer fee / tax manipulation hook",
                idx,
                "Privileged fee/tax setter can raise sell taxes to 99-100%, trapping holder liquidity.",
                "Hardcode immutable fee bounds (e.g. <= 5%) or remove post-deploy fee mutation functions.",
            )

        if _SOL_TIMESTAMP_RAND_RE.search(stripped) and _SOL_RAND_CONTEXT_RE.search(stripped):
            _add(
                "HTP-SOL-009",
                "MEDIUM",
                "weak-randomness",
                "Predictable block.timestamp / blockhash randomness",
                idx,
                "On-chain block attributes are validator-influenceable and unsuitable for secure randomness.",
                "Use a verifiable randomness oracle (VRF) or commit-reveal scheme instead of block.timestamp.",
            )

    return findings


def audit_smart_contract(target_path: str | Path) -> dict[str, Any]:
    """Run offline static Solidity vulnerability and rug-pull heuristic analysis."""
    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Solidity target not found: {target}")

    if target.is_file():
        sol_files = [target]
        base_dir = target.parent
    else:
        sol_files = sorted(p for p in target.rglob("*.sol") if p.is_file())
        base_dir = target

    all_findings: list[dict[str, Any]] = []
    scanned_files: list[str] = []
    for sol_file in sol_files:
        rel = sol_file.name if target.is_file() else sol_file.relative_to(base_dir).as_posix()
        scanned_files.append(rel)
        all_findings.extend(_scan_solidity_file(sol_file, rel))

    severity_summary = {sev: 0 for sev in SEVERITY_ORDER}
    for item in all_findings:
        sev = item["severity"]
        if sev in severity_summary:
            severity_summary[sev] += 1

    risk_level = "CLEAN"
    for sev in SEVERITY_ORDER:
        if severity_summary[sev] > 0:
            risk_level = sev
            break

    return {
        "version": __version__,
        "read_only": True,
        "target": str(target),
        "files_scanned": len(scanned_files),
        "scanned_files": scanned_files,
        "finding_count": len(all_findings),
        "risk_level": risk_level,
        "severity_summary": severity_summary,
        "findings": all_findings,
    }


# ---------------------------------------------------------------------------
# 5. Read-only DFIR wallet & key-exposure scanner (strictly redacting secrets)
# ---------------------------------------------------------------------------

_SKIP_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".webp",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".xz",
        ".pyc",
        ".so",
        ".bin",
        ".iso",
        ".ova",
        ".qcow2",
    }
)
_WIF_RE = re.compile(r"\b(5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})\b")
_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:PRIVATE_KEY|PRIV_KEY|MNEMONIC|SEED_PHRASE)[A-Z0-9_]*)\s*(?:=|:)\s*(["']?)([^\r\n"']+?)\2(?:\s|$|[,;}])"""
)
_JSON_SECRET_RE = re.compile(
    r"""(?i)["']([A-Z0-9_]*(?:private_key|priv_key|mnemonic|seed_phrase)[A-Z0-9_]*)["']\s*:\s*["']([^"']+)["']"""
)
_LOWER_WORDS_RE = re.compile(r"\b[a-z]{3,8}(?:\s+[a-z]{3,8}){11,23}\b")
_SEED_HINT_CONTEXT_RE = re.compile(r"(?:seed|mnemonic|recovery|wallet|backup|bip39|phrase)", re.IGNORECASE)


def _check_bip39_checksum(words: list[str]) -> bool:
    if len(words) not in (12, 24) or any(w not in _BIP39_INDEX for w in words):
        return False
    bits = "".join(f"{_BIP39_INDEX[w]:011b}" for w in words)
    cs_len = len(bits) // 33
    entropy_bits = bits[:-cs_len]
    checksum_bits = bits[-cs_len:]
    entropy_bytes = int(entropy_bits, 2).to_bytes(len(entropy_bits) // 8, "big")
    digest_bits = f"{hashlib.sha256(entropy_bytes).digest()[0]:08b}"
    return digest_bits[:cs_len] == checksum_bits


def _is_eth_v3_keystore(data: Any) -> tuple[bool, dict[str, str]]:
    if not isinstance(data, dict):
        return False, {}
    crypto_block = data.get("crypto") if isinstance(data.get("crypto"), dict) else data.get("Crypto")
    if not isinstance(crypto_block, dict):
        return False, {}
    if "ciphertext" in crypto_block and "kdf" in crypto_block:
        addr = str(data.get("address", "") or "")
        kdf = str(crypto_block.get("kdf", "unknown"))
        cipher = str(crypto_block.get("cipher", "unknown"))
        return True, {"address": addr, "kdf": kdf, "cipher": cipher}
    return False, {}


def _scan_artifact_file(path: Path, display_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if path.suffix.lower() in _SKIP_EXTENSIONS:
        return findings
    try:
        if path.stat().st_size > 5 * 1024 * 1024:
            return findings
    except OSError:
        return findings

    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes:
        return findings
    text = raw_bytes.decode("utf-8", errors="ignore")

    # 1. Ethereum V3 Keystore JSON
    if path.suffix.lower() == ".json" or path.name.startswith("UTC--") or '"ciphertext"' in text:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        is_ks, ks_meta = _is_eth_v3_keystore(parsed)
        if is_ks:
            addr_note = f"address=0x{ks_meta['address'].lstrip('0x')}" if ks_meta["address"] else "address=unspecified"
            findings.append(
                {
                    "rule_id": "HTP-DFIR-KEYSTORE-001",
                    "severity": "HIGH",
                    "artifact_type": "ethereum_v3_keystore",
                    "title": "Ethereum V3 Keystore JSON detected",
                    "file": display_name,
                    "line": 1,
                    "redacted_preview": f"keystore({addr_note}, kdf={ks_meta['kdf']}, cipher={ks_meta['cipher']}, ciphertext=[REDACTED])",
                    "description": "Encrypted Web3/Ethereum V3 keystore JSON containing ciphertext and KDF parameters.",
                }
            )

    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        # 2. WIF Private Keys
        for match in _WIF_RE.finditer(line):
            wif_val = match.group(1)
            chk_ok, decoded, _ = _verify_base58check(wif_val, BTC_BASE58_ALPHABET)
            valid_wif = chk_ok and len(decoded) in (37, 38) and decoded[0] in (0x80, 0xEF)
            findings.append(
                {
                    "rule_id": "HTP-DFIR-WIF-001",
                    "severity": "CRITICAL",
                    "artifact_type": "wif_private_key",
                    "title": "Exposed Bitcoin WIF private key",
                    "file": display_name,
                    "line": line_no,
                    "checksum_valid": valid_wif,
                    "redacted_preview": f"WIF=[REDACTED len={len(wif_val)} checksum_valid={valid_wif}]",
                    "description": "Wallet Import Format (WIF) private key pattern found in plaintext file.",
                }
            )

        # 3. PRIVATE_KEY= / MNEMONIC= / JSON secret fields
        matched_secret_line = False
        for match in _SECRET_ASSIGN_RE.finditer(line):
            key_name, _, secret_val = match.groups()
            matched_secret_line = True
            findings.append(
                {
                    "rule_id": "HTP-DFIR-ENV-001",
                    "severity": "CRITICAL",
                    "artifact_type": "env_secret_leak",
                    "title": f"Exposed secret assignment ({key_name})",
                    "file": display_name,
                    "line": line_no,
                    "redacted_preview": f"{key_name}=[REDACTED len={len(secret_val)}]",
                    "description": f"Plaintext wallet secret assignment for {key_name} detected.",
                }
            )

        if not matched_secret_line:
            for match in _JSON_SECRET_RE.finditer(line):
                key_name, secret_val = match.groups()
                matched_secret_line = True
                findings.append(
                    {
                        "rule_id": "HTP-DFIR-ENV-001",
                        "severity": "CRITICAL",
                        "artifact_type": "json_secret_leak",
                        "title": f"Exposed JSON secret field ({key_name})",
                        "file": display_name,
                        "line": line_no,
                        "redacted_preview": f'"{key_name}": "[REDACTED len={len(secret_val)}]"',
                        "description": f"Plaintext wallet secret field '{key_name}' detected in JSON.",
                    }
                )

        # 4. BIP-39 12/24-word mnemonic phrase hints
        for match in _LOWER_WORDS_RE.finditer(line):
            words = match.group(0).split()
            if len(words) not in (12, 24):
                continue
            bip39_hits = sum(1 for w in words if w in _BIP39_WORD_SET)
            all_bip39 = bip39_hits == len(words)
            hint_context = bool(_SEED_HINT_CONTEXT_RE.search(line))
            if all_bip39 or (hint_context and not matched_secret_line):
                cs_valid = _check_bip39_checksum(words) if all_bip39 else False
                findings.append(
                    {
                        "rule_id": "HTP-DFIR-BIP39-001",
                        "severity": "CRITICAL",
                        "artifact_type": "bip39_mnemonic_hint",
                        "title": f"Potential BIP-39 {len(words)}-word seed phrase exposure",
                        "file": display_name,
                        "line": line_no,
                        "word_count": len(words),
                        "bip39_wordlist_matches": bip39_hits,
                        "checksum_valid": cs_valid,
                        "redacted_preview": f"BIP39_PHRASE=[REDACTED {len(words)} words]",
                        "description": (
                            f"Detected {len(words)}-word mnemonic sequence "
                            f"({bip39_hits}/{len(words)} BIP-39 dictionary words)."
                        ),
                    }
                )

    return findings


def scan_wallet_artifacts(target_dir: str | Path) -> dict[str, Any]:
    """Read-only DFIR scan for keystores, WIF keys, env secret leaks, and BIP-39 hints (always redacted)."""
    target = Path(target_dir)
    if not target.exists():
        raise FileNotFoundError(f"Target path not found: {target}")

    if target.is_file():
        candidates = [target]
        base = target.parent
    else:
        candidates = sorted(p for p in target.rglob("*") if p.is_file())
        base = target

    all_findings: list[dict[str, Any]] = []
    scanned_count = 0
    for path in candidates:
        if path.suffix.lower() in _SKIP_EXTENSIONS:
            continue
        scanned_count += 1
        rel = path.name if target.is_file() else path.relative_to(base).as_posix()
        all_findings.extend(_scan_artifact_file(path, rel))

    severity_summary = {sev: 0 for sev in SEVERITY_ORDER}
    for item in all_findings:
        sev = item["severity"]
        if sev in severity_summary:
            severity_summary[sev] += 1

    risk_level = "CLEAN"
    for sev in SEVERITY_ORDER:
        if severity_summary[sev] > 0:
            risk_level = sev
            break

    return {
        "version": __version__,
        "read_only": True,
        "redacted": True,
        "target": str(target),
        "files_scanned": scanned_count,
        "finding_count": len(all_findings),
        "risk_level": risk_level,
        "severity_summary": severity_summary,
        "findings": all_findings,
    }


# ---------------------------------------------------------------------------
# Click CLI (`htp-chain`)
# ---------------------------------------------------------------------------


def _severity_badge(sev: str) -> str:
    colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "CLEAN": "bold green",
    }
    style = colors.get(sev, "white")
    return f"[{style}]{sev}[/{style}]"


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-chain")
def cli() -> None:
    """Hack the Planet OS Blockchain Forensics & On-Chain DFIR Engine."""


@cli.command("classify")
@click.argument("indicator_or_file")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_classify(indicator_or_file: str, as_json: bool) -> None:
    """Classify multi-chain addresses, tx hashes, and ENS names with offline checksum checks."""
    candidate = Path(indicator_or_file)
    report = classify_blockchain_indicators(candidate if candidate.is_file() else indicator_or_file)
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Chain Classification:[/bold cyan] matched={report['matched_count']} "
        f"valid={report['valid_count']} invalid={report['invalid_count']}"
    )
    if not report["indicators"]:
        console.print("[yellow]No recognized blockchain indicators found.[/yellow]")
        return

    table = Table(title=f"Classified Blockchain Indicators (v{__version__})")
    table.add_column("Indicator", style="cyan")
    table.add_column("Chain", style="magenta")
    table.add_column("Format")
    table.add_column("Valid")
    table.add_column("Details")
    for item in report["indicators"]:
        valid_str = "[green]YES[/green]" if item["valid"] else "[bold red]NO[/bold red]"
        table.add_row(item["value"], item["chain"], item["format"], valid_str, item["details"])
    console.print(table)


@cli.command("trace")
@click.argument("tx_file", type=click.Path(path_type=Path))
@click.option("--watchlist", type=click.Path(path_type=Path), default=None, help="Optional watchlist address file.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_trace(tx_file: Path, watchlist: Path | None, as_json: bool) -> None:
    """Trace offline fund-flow graphs, detect anomalies, and compute 1/2-hop taint."""
    try:
        report = trace_transaction_graph(tx_file, watchlist_path=watchlist)
    except (FileNotFoundError, IsADirectoryError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Fund-Flow Trace:[/bold cyan] txs={report['transaction_count']} "
        f"addresses={report['address_count']} risk={_severity_badge(report['risk_level'])}"
    )
    table = Table(title="Address Flow Summary")
    table.add_column("Address", style="cyan")
    table.add_column("Inflow", justify="right")
    table.add_column("Outflow", justify="right")
    table.add_column("Net", justify="right")
    table.add_column("Taint Hop")
    for addr in report["addresses"]:
        hop = str(addr["taint_hop"]) if addr["taint_hop"] is not None else "-"
        table.add_row(
            addr["address"],
            f"{addr['inflow_total']:g}",
            f"{addr['outflow_total']:g}",
            f"{addr['net_flow']:g}",
            hop,
        )
    console.print(table)
    console.print(Panel(report["mermaid_flowchart"], title="Mermaid Fund-Flow Summary", border_style="cyan"))


@cli.command("decode-calldata")
@click.argument("hex_data")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_decode_calldata(hex_data: str, as_json: bool) -> None:
    """Decode EVM 4-byte selector calldata offline and flag drainer approvals."""
    try:
        report = decode_evm_calldata(hex_data)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]EVM Calldata:[/bold cyan] selector={report['selector']} "
        f"fn={report['signature'] or report['function_name']} risk={_severity_badge(report['risk_level'])}"
    )
    table = Table(title="Decoded ABI Parameters")
    table.add_column("Param", style="cyan")
    table.add_column("Type", style="magenta")
    table.add_column("Value")
    for param in report["params"]:
        table.add_row(param["name"], param["type"], str(param["value"]))
    console.print(table)


@cli.command("audit-contract")
@click.argument("sol_or_dir", type=click.Path(path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_audit_contract(sol_or_dir: Path, as_json: bool) -> None:
    """Run offline static Solidity vulnerability and rug-pull scanner."""
    try:
        report = audit_smart_contract(sol_or_dir)
    except FileNotFoundError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Solidity Audit:[/bold cyan] files={report['files_scanned']} "
        f"findings={report['finding_count']} risk={_severity_badge(report['risk_level'])}"
    )
    if not report["findings"]:
        console.print(Panel("[bold green]CLEAN[/bold green] — Zero Solidity findings.", border_style="green"))
        return
    table = Table(title=f"Solidity Static Findings ({report['finding_count']})")
    table.add_column("Severity")
    table.add_column("Rule ID", style="cyan")
    table.add_column("Location")
    table.add_column("Title")
    for item in report["findings"]:
        table.add_row(
            _severity_badge(item["severity"]),
            item["rule_id"],
            f"{item['file']}:{item['line']}",
            item["title"],
        )
    console.print(table)


@cli.command("artifact-scan")
@click.argument("target_dir", type=click.Path(path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_artifact_scan(target_dir: Path, as_json: bool) -> None:
    """Read-only DFIR scan for wallet keystores, WIF keys, and mnemonic leaks (redacted)."""
    try:
        report = scan_wallet_artifacts(target_dir)
    except FileNotFoundError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Wallet DFIR Artifact Scan:[/bold cyan] files={report['files_scanned']} "
        f"findings={report['finding_count']} risk={_severity_badge(report['risk_level'])}"
    )
    if not report["findings"]:
        console.print(Panel("[bold green]CLEAN[/bold green] — Zero exposed wallet artifacts.", border_style="green"))
        return
    table = Table(title=f"Redacted Wallet & Key Exposure Findings ({report['finding_count']})")
    table.add_column("Severity")
    table.add_column("Rule ID", style="cyan")
    table.add_column("Location")
    table.add_column("Redacted Preview")
    for item in report["findings"]:
        table.add_row(
            _severity_badge(item["severity"]),
            item["rule_id"],
            f"{item['file']}:{item['line']}",
            item["redacted_preview"],
        )
    console.print(table)


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
