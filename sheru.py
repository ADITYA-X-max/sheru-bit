#!/usr/bin/env python3
"""
Sheru Bit (SHERU) — Bitcoin-jaisi Proof-of-Work blockchain — v2
Naam: Sheru Bit | Symbol: SHERU | Max Supply: 20,000,000 (2 crore)

v2 me kya naya hai (Bitcoin jaisa, free me):
1. REAL DIGITAL SIGNATURE — ECDSA secp256k1 (Bitcoin wali hi curve).
   Har transfer transaction sender ki private key se sign hoti hai aur
   mine/receive par verify hoti hai. Nakli/forged signature reject hoti
   hai. Address ab public key se banta hai (Bitcoin jaisa), isliye
   koi bhi verify kar sakta hai ki signature usi wallet ki hai.
2. REAL TARGET-BASED PoW — Bitcoin jaisa target, sirf leading zero nahi.
   Block tabhi valid jab hash < target. Target har 2,016 blocks par
   Bitcoin wale rule se badalta hai (actual/expected time, max 4x).
3. MIGRATION (chain todi nahi gayi): Block #0–#103 purane niyam se
   valid hain (grandfathered — un par signature nahi tha). Block #104
   se naye niyam lagte hain. Purane 3 wallets ki public keys
   key_registry.json me darj hain (migration manifest).
4. Block time: target 600 second hai. 1 computer ~115,000 hash/sec
   karta hai, isliye 600 sec ke liye target 2^230 chahiye (lagbhag
   26 leading zero bits). Koi nakli delay nahi hai — sirf asli PoW.

SHA-256, Difficulty adjustment: har 2,016 blocks par (Bitcoin jaisa), max 4x up/down
Mining reward: pehle era me 50 SHERU/block, halving har 200,000 blocks par.
50 -> 25 -> 12.5 -> 6.25 ... geometric series se 19,999,999.978 banta hai,
baki 0.022 SHERU aakhri block me cap poora karne ke liye milta hai — isse
kul total exactly 20,000,000 hota hai, kabhi upar nahi jata (hard cap).
Ye real blockchain code hai (local/demo network). Iski market value tabhi
banegi jab log use karein — sirf bana lene se keemat nahi milti.
Zero investment: koi paisa, koi paid service, koi exchange nahi.
Live mining: `mine` chalate hi nonce/hash/hashrate terminal par dikhta hai
aur har block mining.log me likha jata hai.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CHAIN_FILE = BASE_DIR / "sheru_chain.json"
WALLETS_DIR = BASE_DIR / "wallets"
KEY_REGISTRY_FILE = BASE_DIR / "key_registry.json"
MINING_LOG = BASE_DIR / "mining.log"

NAME = "Sheru Bit"
SYMBOL = "SHERU"
MAX_SUPPLY_SHERU = 20_000_000
UNIT = 100_000_000  # 1 SHERU = 100,000,000 chhoti unit (Bitcoin ke satoshi jaisi)
MAX_SUPPLY_UNITS = MAX_SUPPLY_SHERU * UNIT

# ---------- Proof-of-Work target (Bitcoin jaisa) ----------
# Hash tabhi valid jab int(hash, 16) < target. Target 256-bit number hai.
# Purana niyam (difficulty 4 = hash "0000" se shuru) ka matlab hai
# target = 2^240. Naya niyam usi ko target ke roop me likhta hai.
LEGACY_TARGET = 1 << 240          # difficulty 4 — block #0–#103
MAX_TARGET = LEGACY_TARGET         # target kabhi isse bada nahi (difficulty 1 se neeche nahi)
# Migration: block #104 se target 2^230. Kyun? 1 computer ~115,000 hash/sec
# karta hai. 600 sec target ke liye chahiye ~115,000 x 600 = 69,000,000 tries
# = lagbhag 2^26. Target = 2^256 / 2^26 = 2^230 (26 leading zero bits).
# Ye ek baar ka documented hard-fork reset hai — Bitcoin ka 4x-per-2016-blocks
# wala niyam purane 0.7 sec wale blocks se 600 sec tak pahunchne me bahut
# saal le leta, isliye target seedha set kiya gaya. Uske baad Bitcoin wala
# adjustment rule hi chalta hai (har 2016 blocks, max 4x).
MIGRATION_HEIGHT = 104
RESET_TARGET = 1 << 230
TARGET_BLOCK_TIME_SECONDS = 600  # 10 minute — Bitcoin jaisa target
DIFFICULTY_ADJUSTMENT_INTERVAL = 2016  # Bitcoin jaisa: har 2016 blocks par
HALVING_INTERVAL = 200_000
INITIAL_REWARD_UNITS = 50 * UNIT
HASHRATE_REFERENCE = 115_000  # is computer par napa hua hashrate (H/s) — sirf estimate ke liye

# ---------- security: address validation ----------
# Address hamesha "sheru1" + 38 hex chars = kul 44 chars. Galat address
# turant reject karo — na balance dekho, na mine karo, na bhejo.
ADDRESS_RE = re.compile(r"^sheru1[0-9a-f]{38}$")


def is_valid_address(address) -> bool:
    return isinstance(address, str) and bool(ADDRESS_RE.match(address))


# =====================================================================
# ECDSA secp256k1 — Bitcoin wali hi curve, sirf Python standard library
# =====================================================================
# Koi bahari library nahi hai (ecdsa/coincurve/cryptography install nahi
# hain), isliye curve ka maths khud likha hai — yehi asli ECDSA hai,
# nakli checksum ya hash-sign nahi. Private key 32-byte number hai,
# public key uska curve point hai, signature (r, s) hai.
P_FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G_POINT = (Gx, Gy)


def _point_add(p1, p2):
    """secp256k1 par do points jodo. None = infinity point."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P_FIELD == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, P_FIELD) % P_FIELD
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P_FIELD) % P_FIELD
    x3 = (lam * lam - x1 - x2) % P_FIELD
    y3 = (lam * (x1 - x3) - y1) % P_FIELD
    return (x3, y3)


def _point_mul(k, point):
    """k * point — double-and-add. k integer, point (x, y)."""
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _compress_pubkey(point):
    x, y = point
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def _decompress_pubkey(pub_bytes):
    """33-byte compressed public key -> (x, y). Galat key par ValueError."""
    if len(pub_bytes) != 33 or pub_bytes[0] not in (0x02, 0x03):
        raise ValueError("Public key 33 byte compressed honi chahiye (02/03 se shuru).")
    x = int.from_bytes(pub_bytes[1:], "big")
    if x >= P_FIELD:
        raise ValueError("Public key ka x galat hai.")
    y_sq = (pow(x, 3, P_FIELD) + 7) % P_FIELD
    y = pow(y_sq, (P_FIELD + 1) // 4, P_FIELD)  # P_FIELD % 4 == 3, isliye sqrt aise milta hai
    if (y * y - y_sq) % P_FIELD != 0:
        raise ValueError("Public key curve par nahi hai.")
    if (y & 1) != (pub_bytes[0] & 1):
        y = P_FIELD - y
    return (x, y)


def privkey_to_pubkey_bytes(priv_hex):
    """Private key (64 hex chars) -> compressed public key (33 bytes)."""
    d = int(priv_hex, 16)
    if not 1 <= d < N_ORDER:
        raise ValueError("Private key 1 aur curve order ke beech honi chahiye.")
    return _compress_pubkey(_point_mul(d, G_POINT))


def pubkey_to_address(pub_bytes):
    """Bitcoin jaisa: address public key ke SHA-256 hash se banta hai."""
    return "sheru1" + hashlib.sha256(bytes(pub_bytes)).hexdigest()[:38]


def _rfc6979_k(priv_int, hash_int):
    """RFC 6979 deterministic nonce — har baar ek hi signature banta hai,
    random k ki galti (jaise Sony PS3 wala case) se bachaav."""
    bx = priv_int.to_bytes(32, "big")
    bh = (hash_int % N_ORDER).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N_ORDER:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(priv_hex, digest_bytes):
    """SHA-256 digest par ECDSA sign karo. Returns 64-byte r||s signature."""
    d = int(priv_hex, 16)
    if not 1 <= d < N_ORDER:
        raise ValueError("Private key galat hai.")
    z = int.from_bytes(digest_bytes, "big")
    k = _rfc6979_k(d, z)
    r = _point_mul(k, G_POINT)[0] % N_ORDER
    if r == 0:
        raise ValueError("Signature ban nahi paya (r=0) — dobara try karo.")
    s = (pow(k, -1, N_ORDER) * (z + r * d)) % N_ORDER
    if s == 0:
        raise ValueError("Signature ban nahi paya (s=0) — dobara try karo.")
    if s > N_ORDER // 2:
        s = N_ORDER - s  # low-s rule (Bitcoin jaisa) — malleability rok
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_digest(pub_bytes, digest_bytes, sig_bytes):
    """ECDSA signature verify karo. Sahi ho to True, warna False."""
    if len(sig_bytes) != 64:
        return False
    try:
        q = _decompress_pubkey(bytes(pub_bytes))
    except ValueError:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if not (1 <= r < N_ORDER and 1 <= s < N_ORDER):
        return False
    z = int.from_bytes(digest_bytes, "big")
    w = pow(s, -1, N_ORDER)
    u1 = (z * w) % N_ORDER
    u2 = (r * w) % N_ORDER
    point = _point_add(_point_mul(u1, G_POINT), _point_mul(u2, q))
    if point is None:
        return False
    return point[0] % N_ORDER == r


# ---------- transaction signing ----------
TX_MSG_PREFIX = "SHERU-TX-v1"


def tx_message(sender, receiver, amount_units, nonce):
    """Sign hone wala canonical message — isme ek bhi akshar badla to
    signature fail ho jayegi. Nonce replay attack rokta hai."""
    return f"{TX_MSG_PREFIX}|{sender}|{receiver}|{int(amount_units)}|{int(nonce)}".encode("utf-8")


def tx_digest(sender, receiver, amount_units, nonce):
    return hashlib.sha256(tx_message(sender, receiver, amount_units, nonce)).digest()


def sign_transfer(priv_hex, sender, receiver, amount_units, nonce):
    """Transfer sign karo. Returns signature hex (128 chars)."""
    return sign_digest(priv_hex, tx_digest(sender, receiver, amount_units, nonce)).hex()


def load_key_registry():
    """Migration manifest: purane (v1) wallets ke address -> public key.
    Ye file migration ke samay wallet files se banayi gayi thi — private
    key kisi ne bahar nahi nikali, sirf public key darj hai."""
    if not KEY_REGISTRY_FILE.exists():
        return {}
    try:
        data = json.loads(KEY_REGISTRY_FILE.read_text(encoding="utf-8"))
        return data.get("keys", {}) if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def sender_transfer_count(chain, sender, pending=None):
    """Migration ke baad se sender ne kitne signed transfer kiye.
    Yehi agle transaction ka nonce hota hai (replay rok)."""
    count = 0
    for block in chain:
        if block.get("index", 0) < MIGRATION_HEIGHT:
            continue
        for tx in block.get("transactions", []):
            if tx.get("type") == "transfer" and tx.get("sender") == sender:
                count += 1
    if pending:
        for tx in pending:
            if tx.get("type") == "transfer" and tx.get("sender") == sender:
                count += 1
    return count


def verify_transfer_tx(tx, chain=None, pending=None, transfer_counts=None):
    """Ek transfer transaction ki poori jaanch. Returns (ok, error)."""
    if not isinstance(tx, dict):
        return False, "Transaction dict nahi hai."
    if tx.get("type") != "transfer":
        return False, "Type 'transfer' nahi hai."
    sender = tx.get("sender")
    receiver = tx.get("receiver")
    if not is_valid_address(sender):
        return False, "Sender address galat hai."
    if not is_valid_address(receiver):
        return False, "Receiver address galat hai."
    if sender == receiver:
        return False, "Sender aur receiver ek hi hain."
    try:
        amount_units = int(tx.get("amount_units", 0))
    except (TypeError, ValueError):
        return False, "Amount number nahi hai."
    if amount_units <= 0:
        return False, "Amount 0 ya negative hai."
    sig_hex = tx.get("signature", "")
    pub_hex = tx.get("public_key", "")
    nonce = tx.get("nonce")
    if not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return False, "Signature nahi hai ya galat size hai — bina sign ke transaction nahi chalegi."
    if not isinstance(pub_hex, str) or len(pub_hex) != 66:
        return False, "Public key nahi hai ya galat size hai."
    if not isinstance(nonce, int) or nonce < 0:
        return False, "Nonce nahi hai ya galat hai."
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return False, "Signature ya public key hex nahi hai."
    # 1. Public key sach me sender ki hai ya nahi?
    registry = load_key_registry()
    if sender in registry:
        if registry[sender].lower() != pub_hex.lower():
            return False, "Public key is address ki registered key se nahi milti."
    else:
        if pubkey_to_address(pub_bytes) != sender:
            return False, "Public key se bana address sender se nahi milta."
    # 2. Nonce sahi hai ya nahi? (replay rok)
    if transfer_counts is not None:
        expected_nonce = transfer_counts.get(sender, 0)
    elif chain is not None:
        expected_nonce = sender_transfer_count(chain, sender, pending)
    else:
        expected_nonce = nonce  # chain nahi di to nonce check skip
    if nonce != expected_nonce:
        return False, f"Nonce galat hai — {expected_nonce} hona chahiye tha, {nonce} mila (replay?)."
    # 3. Signature verify karo
    digest = tx_digest(sender, receiver, amount_units, nonce)
    if not verify_digest(pub_bytes, digest, sig_bytes):
        return False, "Signature verify nahi hui — nakli ya galat key se sign hai."
    return True, ""


def filter_valid_pending(chain, pending, base_txs=None):
    """Pending me se sirf sahi signed transactions chuno (mining ke liye).
    base_txs = is block me pehle se daale tx (jaise miner reward) — balance
    check me ye bhi gine jate hain. Returns (included_list, skipped_list)."""
    counts = {}
    for block in chain:
        if block.get("index", 0) < MIGRATION_HEIGHT:
            continue
        for tx in block.get("transactions", []):
            if tx.get("type") == "transfer":
                counts[tx["sender"]] = counts.get(tx["sender"], 0) + 1
    included, skipped = [], []
    base_txs = list(base_txs or [])
    for tx in pending or []:
        if tx.get("type") != "transfer":
            skipped.append((tx, "type transfer nahi hai"))
            continue
        # balance check: chain + is block me ab tak ke tx (reward + included)
        temp_chain = list(chain) + [{"transactions": base_txs + included}]
        bal = get_balance_units(tx["sender"], temp_chain)
        if bal < int(tx.get("amount_units", 0)):
            skipped.append((tx, "balance kam hai"))
            continue
        ok, err = verify_transfer_tx(tx, transfer_counts=counts)
        if not ok:
            skipped.append((tx, err))
            continue
        included.append(tx)
        counts[tx["sender"]] = counts.get(tx["sender"], 0) + 1
    return included, skipped


# ---------- unit helpers ----------

def shru_to_units(amount_str) -> int:
    """'10.5' SHERU -> units (int). Galat input par ValueError."""
    try:
        d = Decimal(str(amount_str))
    except (InvalidOperation, ValueError):
        raise ValueError(f"Galat amount: {amount_str}")
    if d <= 0:
        raise ValueError("Amount 0 se bada hona chahiye.")
    units = int(d * UNIT)
    if Decimal(units) / UNIT != d:
        raise ValueError("Amount 8 decimal se zyada nahi ho sakta.")
    return units


def units_to_shru(units: int) -> str:
    """units -> '10.5' jaisi saaf string, bina faltu zero ke."""
    d = (Decimal(units) / Decimal(UNIT)).normalize()
    return format(d, "f")


def units_to_float(units: int) -> float:
    return float(Decimal(units) / Decimal(UNIT))


# ---------- hashing / block / target ----------

def calculate_hash(index, timestamp, transactions, previous_hash, nonce) -> str:
    data = {
        "index": index,
        "timestamp": timestamp,
        "transactions": transactions,
        "previous_hash": previous_hash,
        "nonce": nonce,
    }
    text = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _block_target(block):
    """Block me darj target (hex) -> int. Purane blocks me target nahi
    hai — unka target LEGACY_TARGET hai."""
    t = block.get("target") if isinstance(block, dict) else None
    if isinstance(t, str):
        try:
            return int(t, 16)
        except ValueError:
            pass
    return LEGACY_TARGET


def target_bits(target):
    """Target ko leading zero bits me batao (jaise 26 bits)."""
    if target <= 0:
        return 256
    return 256 - (target - 1).bit_length()


def expected_tries(target):
    """Is target par ek block ke liye ausat kitne hash try chahiye."""
    return (1 << 256) // target


def expected_block_seconds(target, hashrate=HASHRATE_REFERENCE):
    """Ausat block time (second) — hashrate ke hisaab se."""
    return expected_tries(target) / hashrate


def get_target_for_height(chain, height: int) -> int:
    """Bitcoin-jaisa target rule.
    - height < 104: LEGACY_TARGET (difficulty 4, hash '0000' se shuru)
    - height == 104: RESET_TARGET (2^230) — ek baar ka documented reset,
      taaki block time ~600 sec ho jaye. Uske baad Bitcoin wala rule.
    - uske baad: pichhle block ka target hi chalta hai, sirf har 2,016
      blocks par (104 se gin kar) actual/expected time se badalta hai,
      max 4x up/down (Bitcoin jaisa)."""
    if height < MIGRATION_HEIGHT:
        return LEGACY_TARGET
    if height == MIGRATION_HEIGHT:
        return RESET_TARGET
    if chain is None or len(chain) < height:
        return RESET_TARGET
    if (height - MIGRATION_HEIGHT) % DIFFICULTY_ADJUSTMENT_INTERVAL == 0:
        prev_target = _block_target(chain[height - 1])
        start = chain[height - 1 - DIFFICULTY_ADJUSTMENT_INTERVAL]
        end = chain[height - 1]
        actual = end["timestamp"] - start["timestamp"]
        expected = DIFFICULTY_ADJUSTMENT_INTERVAL * TARGET_BLOCK_TIME_SECONDS
        if actual <= 0:
            actual = 1
        new_target = prev_target * int(actual) // expected
        new_target = max(prev_target // 4, min(prev_target * 4, new_target))
        return min(new_target, MAX_TARGET)
    return _block_target(chain[height - 1])


def mine_nonce(index, timestamp, transactions, previous_hash, target, live=True):
    """Proof-of-Work: nonce dhoondho jab tak int(hash, 16) < target na ho.
    Yehi asli mining hai — koi nakli delay nahi, sirf hash try karna.
    Live mining: har 20,000 try par nonce / hash / hashrate print hota hai."""
    nonce = 0
    start = time.time()
    while True:
        h = calculate_hash(index, timestamp, transactions, previous_hash, nonce)
        if int(h, 16) < target:
            return nonce, h, nonce + 1, time.time() - start
        nonce += 1
        if live and nonce % 20000 == 0:
            now = time.time()
            elapsed = now - start
            hashrate = nonce / elapsed if elapsed > 0 else 0
            print(
                f"  mining... nonce={nonce} try_hash={h[:16]}... "
                f"hashrate={hashrate:,.0f} H/s elapsed={elapsed:.1f}s "
                f"target_bits={target_bits(target)} (hash < target chahiye)"
            )


def make_block(index, transactions, previous_hash, target=None, chain=None):
    timestamp = time.time()
    if target is None:
        target = get_target_for_height(chain, index) if chain is not None else LEGACY_TARGET
    nonce, h, tries, elapsed = mine_nonce(index, timestamp, transactions, previous_hash, target)
    return {
        "index": index,
        "timestamp": timestamp,
        "transactions": transactions,
        "previous_hash": previous_hash,
        "nonce": nonce,
        "hash": h,
        "target": f"{target:064x}",
        "target_bits": target_bits(target),
        "difficulty": max(1, target_bits(target) // 4),
        "mining_tries": tries,
        "mining_seconds": round(elapsed, 2),
    }


def create_genesis_block():
    # Genesis: index 0, koi transaction nahi, previous_hash 64 zero.
    return make_block(0, [], "0" * 64, target=LEGACY_TARGET)


def log_mining(block, miner, reward_units, elapsed, hashrate):
    """Har mined block ka record mining.log me — miner dashboard isi ko padhta hai."""
    line = (
        f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Block #{block['index']} | "
        f"hash={block['hash']} | nonce={block['nonce']} | "
        f"target_bits={block.get('target_bits', '?')} | "
        f"tries={block.get('mining_tries', '?')} | time={elapsed:.2f}s | "
        f"hashrate={hashrate:,.0f} H/s | reward={units_to_shru(reward_units)} SHERU | "
        f"miner={miner}\n"
    )
    with open(MINING_LOG, "a", encoding="utf-8") as f:
        f.write(line)
    return line


# ---------- reward / supply ----------

def block_reward_units(height: int, total_mined_units: int) -> int:
    """height = banne wale block ka index. Halving har 200,000 blocks par.
    Sach: geometric series (50+25+12.5+...) se 19,999,999.978 SHERU banta
    hai — Bitcoin me bhi aisa hi hota hai (21M se thoda kam), kyunki
    chhoti unit se neeche reward kat jata hai. Isliye tail rule:
    jab halving se reward 0 ho jaye lekin cap me abhi 0.022 SHERU bacha
    ho, to aakhri block me wahi bacha hua amount milta hai. Isse kul
    total exactly 20,000,000 hota hai aur kabhi upar nahi jata."""
    if total_mined_units >= MAX_SUPPLY_UNITS:
        return 0
    remaining = MAX_SUPPLY_UNITS - total_mined_units
    era = height // HALVING_INTERVAL
    if era >= 63:
        return remaining  # tail: bacha hua hi aakhri reward hai
    reward = INITIAL_REWARD_UNITS >> era  # 50 -> 25 -> 12.5 -> ...
    if reward <= 0:
        return remaining  # tail: 0.022 SHERU wala aakhri block
    return min(reward, remaining)


def get_total_mined_units(chain) -> int:
    total = 0
    for block in chain:
        for tx in block.get("transactions", []):
            if tx.get("type") == "reward":
                total += int(tx.get("amount_units", 0))
    return total


def get_balance_units(address: str, chain, pending=None) -> int:
    bal = 0
    for block in chain:
        for tx in block.get("transactions", []):
            amt = int(tx.get("amount_units", 0))
            if tx.get("receiver") == address:
                bal += amt
            if tx.get("sender") == address:
                bal -= amt
    if pending:
        for tx in pending:
            amt = int(tx.get("amount_units", 0))
            if tx.get("sender") == address:
                bal -= amt
    return bal


# ---------- persistence ----------

def default_data():
    return {
        "name": NAME,
        "symbol": SYMBOL,
        "max_supply": MAX_SUPPLY_SHERU,
        "difficulty": 4,
        "target_block_time_seconds": TARGET_BLOCK_TIME_SECONDS,
        "difficulty_adjustment_interval": DIFFICULTY_ADJUSTMENT_INTERVAL,
        "halving_interval": HALVING_INTERVAL,
        "initial_reward": 50,
        "chain": [create_genesis_block()],
        "pending_transactions": [],
    }


def load_data():
    if not CHAIN_FILE.exists():
        data = default_data()
        save_data(data)
        return data
    with open(CHAIN_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    # purani file me field missing ho to default bhar do
    # NOTE: setdefault() me create_genesis_block() likhne se har load par
    # ek bekar genesis mine ho jata tha — isliye if se check karo.
    data.setdefault("pending_transactions", [])
    if not data.get("chain"):
        data["chain"] = [create_genesis_block()]
    return data


def save_data(data):
    with open(CHAIN_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ---------- validation ----------

def validate_chain(chain):
    """Saare hashes, previous_hash links, PoW target, reward aur (block
    #104 se) signatures verify karo. Returns (is_valid, errors_list).
    Block #0–#103 grandfathered hain — un par signature check nahi lagta,
    kyunki us samay signature system tha hi nahi. Unke hash, link, reward
    aur balance ki jaanch waise hi hoti hai."""
    errors = []
    if not chain:
        return False, ["Chain khaali hai."]
    # Genesis check
    g = chain[0]
    if g.get("index") != 0 or g.get("previous_hash") != "0" * 64:
        errors.append("Genesis block galat hai.")
    balances = {}
    transfer_counts = {}
    total_mined = 0
    for i, block in enumerate(chain):
        # 1. hash dobara calculate karo
        expected = calculate_hash(
            block["index"], block["timestamp"], block["transactions"],
            block["previous_hash"], block["nonce"],
        )
        if expected != block.get("hash"):
            errors.append(f"Block {i}: hash match nahi karta.")
        # 2. PoW target check — hash < target hona chahiye
        want_target = get_target_for_height(chain, block.get("index", i))
        if int(str(block.get("hash", "f" * 64)), 16) >= want_target:
            errors.append(
                f"Block {i}: PoW target poora nahi (hash < target chahiye, "
                f"target_bits {target_bits(want_target)})."
            )
        if "target" in block and _block_target(block) != want_target:
            errors.append(f"Block {i}: darj target sahi nahi hai.")
        # 3. previous_hash link + index
        if i > 0:
            if block.get("previous_hash") != chain[i - 1].get("hash"):
                errors.append(f"Block {i}: previous_hash pichhle block se nahi milta.")
            if block.get("index") != chain[i - 1].get("index") + 1:
                errors.append(f"Block {i}: index sequence tooti hui hai.")
        # 4. transactions + balances (+ block #104 se signature)
        is_new_era = block.get("index", i) >= MIGRATION_HEIGHT
        for tx in block.get("transactions", []):
            amt = int(tx.get("amount_units", 0))
            if amt <= 0:
                errors.append(f"Block {i}: transaction amount 0 ya negative hai.")
            if tx.get("type") == "reward":
                # reward us block ke time ke hisaab se bilkul sahi hona chahiye
                # (halving + hard cap + tail rule — block_reward_units hi sach hai)
                expected_reward = block_reward_units(block["index"], total_mined)
                if amt != expected_reward:
                    errors.append(
                        f"Block {i}: reward {units_to_shru(amt)} SHERU galat hai, "
                        f"sahi reward {units_to_shru(expected_reward)} SHERU hona chahiye."
                    )
                total_mined += amt
                receiver = tx.get("receiver")
                balances[receiver] = balances.get(receiver, 0) + amt
            elif tx.get("type") == "transfer":
                sender = tx.get("sender")
                receiver = tx.get("receiver")
                if sender == receiver:
                    errors.append(f"Block {i}: sender aur receiver ek hi hain.")
                if is_new_era:
                    ok, err = verify_transfer_tx(tx, transfer_counts=transfer_counts)
                    if not ok:
                        errors.append(f"Block {i}: signature check fail — {err}")
                # us time tak sender ke paas paisa tha ya nahi — running balance
                if balances.get(sender, 0) < amt:
                    errors.append(
                        f"Block {i}: {sender} ke paas {units_to_shru(amt)} SHERU nahi the "
                        f"(balance {units_to_shru(balances.get(sender, 0))}). Double-spend / galat balance."
                    )
                balances[sender] = balances.get(sender, 0) - amt
                balances[receiver] = balances.get(receiver, 0) + amt
                transfer_counts[sender] = transfer_counts.get(sender, 0) + 1
            else:
                errors.append(f"Block {i}: unknown transaction type '{tx.get('type')}'.")
    if total_mined > MAX_SUPPLY_UNITS:
        errors.append(
            f"Total mined {units_to_shru(total_mined)} SHERU max supply "
            f"{MAX_SUPPLY_SHERU} se zyada hai — hard cap toota!"
        )
    return (len(errors) == 0), errors


# ---------- wallets ----------

def create_wallet():
    """Naya wallet (v2 scheme) — address public key se banta hai
    (Bitcoin jaisa), isliye koi bhi signature verify kar sakta hai."""
    WALLETS_DIR.mkdir(parents=True, exist_ok=True)
    private_key = secrets.token_hex(32)  # 64 hex chars
    pub_bytes = privkey_to_pubkey_bytes(private_key)
    address = pubkey_to_address(pub_bytes)
    wallet = {
        "address": address,
        "public_key": pub_bytes.hex(),
        "private_key": private_key,
        "scheme": "v2-pubkey",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "note": "DEMO wallet — private key ko kisi se share mat karo. Ye file hi tumhara wallet hai.",
    }
    path = WALLETS_DIR / f"{address}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(wallet, f, indent=2)
    return wallet, path


def load_wallet(address):
    """Wallet file padho. Returns dict ya None."""
    path = WALLETS_DIR / f"{address}.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def wallet_exists(address: str) -> bool:
    return (WALLETS_DIR / f"{address}.json").exists()


def wallet_pubkey_hex(address):
    """Wallet ki public key (hex) nikalo — pehle wallet file se, warna
    key registry se (purane wallets ke liye)."""
    w = load_wallet(address)
    if w and w.get("public_key"):
        return w["public_key"]
    return load_key_registry().get(address)


# ---------- commands ----------

def cmd_create_wallet(args):
    wallet, path = create_wallet()
    print(f"Naya wallet ban gaya!")
    print(f"Address:     {wallet['address']}")
    print(f"Public key:  {wallet['public_key']}")
    print(f"Private key: {wallet['private_key']}")
    print(f"File:        {path}")
    print("Private key ko sambhal kar rakho, kisi ko mat do. Balance abhi 0 SHERU hai — mine karke kamao.")


def cmd_pubkey(args):
    if not is_valid_address(args.address):
        print("Galti: address galat hai.")
        return 1
    pub = wallet_pubkey_hex(args.address)
    if not pub:
        print(f"Galti: {args.address} ki public key nahi mili (wallet file ya key registry me nahi hai).")
        return 1
    print(f"Address:    {args.address}")
    print(f"Public key: {pub}")
    return 0


def cmd_balance(args):
    if not is_valid_address(args.address):
        print("Galti: address galat hai. Address 'sheru1' se shuru hona chahiye aur kul 44 akshar ka hona chahiye.")
        return 1
    data = load_data()
    bal = get_balance_units(args.address, data["chain"])
    print(f"Address: {args.address}")
    print(f"Balance: {units_to_shru(bal)} SHERU")


def build_signed_tx(sender, receiver, amount_units, chain, pending):
    """Wallet file se private key lekar signed transfer banao."""
    wallet = load_wallet(sender)
    if not wallet or not wallet.get("private_key"):
        raise ValueError(f"Sender wallet '{sender}' nahi mila ya usme private key nahi hai.")
    pub_hex = wallet.get("public_key")
    if not pub_hex:
        pub_hex = privkey_to_pubkey_bytes(wallet["private_key"]).hex()
    nonce = sender_transfer_count(chain, sender, pending)
    sig_hex = sign_transfer(wallet["private_key"], sender, receiver, amount_units, nonce)
    return {
        "sender": sender,
        "receiver": receiver,
        "amount": units_to_float(amount_units),
        "amount_units": amount_units,
        "type": "transfer",
        "public_key": pub_hex,
        "signature": sig_hex,
        "nonce": nonce,
    }


def cmd_sign_tx(args):
    """Signed transaction banao (node API ko bhejne ke liye) — pending me nahi dalta."""
    if not is_valid_address(args.sender) or not is_valid_address(args.receiver):
        print("Galti: sender ya receiver ka address galat hai.")
        return 1
    if args.sender == args.receiver:
        print("Galti: sender aur receiver ek hi nahi ho sakte.")
        return 1
    try:
        amount_units = shru_to_units(args.amount)
    except ValueError as e:
        print(f"Galti: {e}")
        return 1
    data = load_data()
    bal = get_balance_units(args.sender, data["chain"], data.get("pending_transactions", []))
    if bal < amount_units:
        print(f"Galti: balance kam hai. Tumhare paas {units_to_shru(bal)} SHERU hai.")
        return 1
    try:
        tx = build_signed_tx(args.sender, args.receiver, amount_units,
                             data["chain"], data.get("pending_transactions", []))
    except ValueError as e:
        print(f"Galti: {e}")
        return 1
    print(json.dumps(tx, indent=2))
    return 0


def cmd_mine(args):
    if not is_valid_address(args.miner):
        print("Galti: miner address galat hai. Address 'sheru1' se shuru hona chahiye aur kul 44 akshar ka hona chahiye.")
        return 1
    if not wallet_exists(args.miner):
        print(f"Galti: miner wallet '{args.miner}' nahi mila. Pehle 'create-wallet' chalao.")
        return 1
    data = load_data()
    chain = data["chain"]
    pending = list(data.get("pending_transactions", []))
    total_mined = get_total_mined_units(chain)
    height = len(chain)  # agle block ka index
    reward = block_reward_units(height, total_mined)
    if reward <= 0:
        print("Mining band: max supply 20,000,000 SHERU poori ho gayi. Ab koi reward nahi.")
        return 1
    txs = []
    # miner reward transaction — hamesha pehle
    txs.append({
        "sender": "NETWORK",
        "receiver": args.miner,
        "amount": units_to_float(reward),
        "amount_units": reward,
        "type": "reward",
    })
    # pending transfers ko block me daalo — sirf sahi signed wale
    included, skipped = filter_valid_pending(chain, pending, base_txs=txs)
    for tx in included:
        txs.append(tx)
    for tx, reason in skipped:
        print(f"Skip: {tx.get('sender')} ka transfer nahi liya — {reason}")
    target = get_target_for_height(chain, height)
    print(f"Mining shuru: Block #{height} | Target bits {target_bits(target)} "
          f"(hash < target chahiye) | Ausat time ~{expected_block_seconds(target):.0f}s "
          f"(target {TARGET_BLOCK_TIME_SECONDS}s) | Reward {units_to_shru(reward)} SHERU")
    print(f"  Miner: {args.miner}")
    start = time.time()
    block = make_block(height, txs, chain[-1]["hash"], target=target, chain=chain)
    elapsed = time.time() - start
    hashrate = block.get("mining_tries", 1) / elapsed if elapsed > 0 else 0
    chain.append(block)
    # jo pending include hue, unhe pending se hatao
    data["pending_transactions"] = [t for t in pending if t not in included]
    save_data(data)
    log_line = log_mining(block, args.miner, reward, elapsed, hashrate)
    total_after = get_total_mined_units(chain)
    print(f"Block #{block['index']} MIL GAYA!")
    print(f"Hash:       {block['hash']}")
    print(f"Nonce:      {block['nonce']}")
    print(f"Tries:      {block.get('mining_tries', '?')} hash try kiye")
    print(f"Hashrate:   {hashrate:,.0f} H/s")
    print(f"Time:       {elapsed:.2f} second (target {TARGET_BLOCK_TIME_SECONDS}s — 1 computer mine kar raha hai, time luck par upar-neeche hota hai)")
    print(f"Target bits: {block.get('target_bits')}")
    print(f"Reward:     {units_to_shru(reward)} SHERU -> {args.miner}")
    print(f"Transfers:  {len(included)} is block me")
    print(f"Total mined: {units_to_shru(total_after)} / {MAX_SUPPLY_SHERU} SHERU")
    print(f"Miner balance: {units_to_shru(get_balance_units(args.miner, chain))} SHERU")
    print(f"Mining log: mining.log me likha gaya")
    return 0


def cmd_send(args):
    if not is_valid_address(args.sender):
        print("Galti: bhejne wale ka address galat hai. Address 'sheru1' se shuru hona chahiye aur kul 44 akshar ka hona chahiye.")
        return 1
    if not is_valid_address(args.receiver):
        print("Galti: paane wale ka address galat hai. Address 'sheru1' se shuru hona chahiye aur kul 44 akshar ka hona chahiye.")
        return 1
    if not wallet_exists(args.sender):
        print(f"Galti: sender wallet '{args.sender}' nahi mila. Pehle 'create-wallet' chalao.")
        return 1
    try:
        amount_units = shru_to_units(args.amount)
    except ValueError as e:
        print(f"Galti: {e}")
        return 1
    if args.sender == args.receiver:
        print("Galti: sender aur receiver ek hi nahi ho sakte.")
        return 1
    data = load_data()
    bal = get_balance_units(args.sender, data["chain"], data.get("pending_transactions", []))
    if bal < amount_units:
        print(f"Galti: balance kam hai. Tumhare paas {units_to_shru(bal)} SHERU hai, tum {args.amount} SHERU bhejna chahte ho.")
        print("Pehle mine karo, phir bhejo.")
        return 1
    try:
        tx = build_signed_tx(args.sender, args.receiver, amount_units,
                             data["chain"], data.get("pending_transactions", []))
    except ValueError as e:
        print(f"Galti: {e}")
        return 1
    ok, err = verify_transfer_tx(tx, chain=data["chain"],
                                 pending=data.get("pending_transactions", []))
    if not ok:
        print(f"Galti: apni hi signature verify nahi hui — {err}")
        return 1
    data["pending_transactions"].append(tx)
    save_data(data)
    print(f"Transaction sign karke pending me daal di gayi! (ECDSA secp256k1 signature)")
    print(f"{args.sender} -> {args.receiver} : {units_to_shru(amount_units)} SHERU (nonce {tx['nonce']})")
    print("Ab 'mine' chalao — agle block mine hote hi ye transaction chain me jud jayegi.")
    return 0


def cmd_chain_info(args):
    data = load_data()
    chain = data["chain"]
    total_mined = get_total_mined_units(chain)
    valid, errors = validate_chain(chain)
    next_height = len(chain)
    next_reward = block_reward_units(next_height, total_mined)
    next_halving_at = ((next_height // HALVING_INTERVAL) + 1) * HALVING_INTERVAL
    cur_target = get_target_for_height(chain, next_height)
    next_adjust_at = MIGRATION_HEIGHT + (
        (next_height - MIGRATION_HEIGHT) // DIFFICULTY_ADJUSTMENT_INTERVAL + 1
    ) * DIFFICULTY_ADJUSTMENT_INTERVAL if next_height >= MIGRATION_HEIGHT else MIGRATION_HEIGHT
    registry = load_key_registry()
    print(f"=== {NAME} ({SYMBOL}) — v2 (ECDSA secp256k1 signatures + target PoW) ===")
    print(f"Total blocks:      {len(chain)}")
    print(f"Total mined:       {units_to_shru(total_mined)} / {MAX_SUPPLY_SHERU} SHERU")
    print(f"Bacha hua supply:  {units_to_shru(MAX_SUPPLY_UNITS - total_mined)} SHERU")
    print(f"Target bits:       {target_bits(cur_target)} (hash < target chahiye)")
    print(f"Ausat block time:  ~{expected_block_seconds(cur_target):.0f} second (target {TARGET_BLOCK_TIME_SECONDS}s, hashrate ~{HASHRATE_REFERENCE:,} H/s)")
    print(f"Signatures:       Block #{MIGRATION_HEIGHT} se har transfer par ECDSA secp256k1 signature zaroori hai (us se pehle ke blocks grandfathered hain)")
    print(f"Key registry:      {len(registry)} purane wallet ki public keys darj hain")
    print(f"Agla difficulty adjustment: block #{next_adjust_at} par (har {DIFFICULTY_ADJUSTMENT_INTERVAL} blocks, max 4x)")
    print(f"Agla reward:       {units_to_shru(next_reward)} SHERU / block")
    print(f"Agli halving:      block #{next_halving_at} par (har {HALVING_INTERVAL} blocks)")
    print(f"Pending tx:        {len(data.get('pending_transactions', []))}")
    print(f"Chain valid:       {'YES — sahi hai' if valid else 'NO — gadbad hai'}")
    if not valid:
        for e in errors:
            print(f"  - {e}")
    print(f"Last block hash:   {chain[-1]['hash']}")
    print(f"Last block nonce:  {chain[-1].get('nonce')} | tries: {chain[-1].get('mining_tries', '?')}")


def cmd_validate(args):
    data = load_data()
    valid, errors = validate_chain(data["chain"])
    if valid:
        print(f"Chain VALID hai — {len(data['chain'])} blocks, saare hash, target aur signature sahi hain.")
        return 0
    print("Chain INVALID hai:")
    for e in errors:
        print(f"  - {e}")
    return 1


def cmd_mining_log(args):
    if not MINING_LOG.exists():
        print("Abhi koi mining log nahi hai — pehle 'mine' chalao.")
        return 0
    lines = MINING_LOG.read_text(encoding="utf-8").strip().splitlines()
    print(f"Mining log — kul {len(lines)} block mine hue (aakhri {args.last} dikha raha hun):")
    for line in lines[-args.last:]:
        print(line)
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="sheru.py",
        description="Sheru Bit (SHERU) — Bitcoin-jaisi Proof-of-Work blockchain. Max supply 2 crore. v2: ECDSA signatures + target PoW.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("create-wallet", help="Naya wallet banao (address + public key + private key)")

    p = sub.add_parser("pubkey", help="Kisi address ki public key dikhao")
    p.add_argument("--address", required=True, help="Wallet address")

    p = sub.add_parser("balance", help="Kisi address ka balance dekho")
    p.add_argument("--address", required=True, help="Wallet address")

    p = sub.add_parser("mine", help="Naya block mine karo aur reward pao")
    p.add_argument("--miner", required=True, help="Miner ka wallet address (reward isi ko milega)")

    p = sub.add_parser("send", help="Sign karke SHERU bhejo (pending me jayega, mine par confirm hoga)")
    p.add_argument("--from", dest="sender", required=True, help="Bhejne wale ka address")
    p.add_argument("--to", dest="receiver", required=True, help="Paane wale ka address")
    p.add_argument("--amount", required=True, help="Kitne SHERU, jaise 10 ya 2.5")

    p = sub.add_parser("sign-tx", help="Signed transaction banao (node API ko bhejne ke liye, pending me nahi dalta)")
    p.add_argument("--from", dest="sender", required=True, help="Bhejne wale ka address")
    p.add_argument("--to", dest="receiver", required=True, help="Paane wale ka address")
    p.add_argument("--amount", required=True, help="Kitne SHERU, jaise 10 ya 2.5")

    sub.add_parser("chain-info", help="Chain ki jaankari: blocks, total mined, target, reward, halving")
    sub.add_parser("validate", help="Poori chain verify karo — hash, target, signature, link aur balance")

    p = sub.add_parser("mining-log", help="Mining ka record dikhao — hash, nonce, hashrate, reward")
    p.add_argument("--last", type=int, default=10, help="Aakhri kitne block dikhane hain (default 10)")

    args = parser.parse_args()
    if args.command == "create-wallet":
        return cmd_create_wallet(args) or 0
    elif args.command == "pubkey":
        return cmd_pubkey(args) or 0
    elif args.command == "balance":
        return cmd_balance(args) or 0
    elif args.command == "mine":
        return cmd_mine(args)
    elif args.command == "send":
        return cmd_send(args)
    elif args.command == "sign-tx":
        return cmd_sign_tx(args)
    elif args.command == "chain-info":
        cmd_chain_info(args)
    elif args.command == "validate":
        return cmd_validate(args)
    elif args.command == "mining-log":
        return cmd_mining_log(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
