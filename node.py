#!/usr/bin/env python3
"""
Sheru Bit (SHERU) — Public Node
================================
Ye Sheru Bit ka public node hai. Sirf Python standard library use karta hai
(koi Flask, koi paid service nahi). Ek node HTTP API chalata hai, dusre node
isse jud kar chain sync kar sakte hain — yahi Bitcoin-jaisa network hai.

Chalana:
    python3 node.py --port 5000
    python3 node.py --port 5001 --data-dir /tmp/sheru-node-a

Endpoints:
    GET  /                    node ki jaankari
    GET  /info                blocks, mined, difficulty, reward, halving, peers
    GET  /chain               poori chain + pending transactions
    GET  /balance?address=... kisi address ka balance
    GET  /pending             pending transactions
    GET  /validate            chain sahi hai ya nahi
    GET  /nodes               registered peer nodes
    POST /wallet/new          naya wallet banao (address + private key)
    POST /mine                {"miner": "sheru1..."} — naya block mine karo
    POST /transactions/new    {"sender": "...", "receiver": "...", "amount": 10}
    POST /nodes/register      {"nodes": ["http://127.0.0.1:5001"]}
    GET  /nodes/resolve       sabse lambi sahi chain se sync karo
    GET  /curve/price         bonding-curve keemat (demo) — price = 0.001 + 0.0001 x net_sold
    GET  /curve/trades        saari demo trades (trades_log.json)
    POST /curve/trade         {"type": "buy"|"sell", "amount": 10} — demo trade, demo credits se

Sach — pehle padh lo:
- v2 se isme REAL digital signature hai (ECDSA secp256k1, Bitcoin wali
  curve) — har transfer sender ki private key se sign hota hai aur
  mine/receive par verify hota hai. Nakli signature reject hoti hai.
  Block #104 se signature zaroori hai; us se pehle ke blocks
  grandfathered hain (migration manifest key_registry.json me hai).
- Sheru Bit ki market value abhi 0 hai. Node chalane se keemat nahi banti,
  value tabhi banegi jab log use karein.
- Private key kabhi kisi ko mat do. Wallet files ko public jagah mat dalo.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.request
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

# sheru.py ke pure functions reuse karo (hash, validation, reward, difficulty)
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import sheru as core
import bonding_curve as curve
import p2p_orders as p2pmod

NAME = "Sheru Bit"
SYMBOL = "SHERU"

# ---------- security limits ----------
# Address: "sheru1" + 38 hex chars = kul 44 chars. Galat address turant reject.
ADDRESS_RE = re.compile(r"^sheru1[0-9a-f]{38}$")
MAX_BODY_BYTES = 10_000      # request body 10 KB se bada ho to reject (flood rok)
MAX_PENDING_TX = 1_000       # pending transactions ki limit (memory flood rok)
MAX_PEERS = 50               # peer nodes ki limit


def is_valid_address(address) -> bool:
    return isinstance(address, str) and bool(ADDRESS_RE.match(address))


class NodeState:
    """Ek node ka data: apni chain, pending tx, peers. Apne data-dir me save hota hai."""

    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "wallets").mkdir(parents=True, exist_ok=True)
        self.chain_file = self.data_dir / "sheru_chain.json"
        self.mining_log = self.data_dir / "mining.log"
        self.curve_log = self.data_dir / "trades_log.json"
        self.lock = threading.Lock()
        self.peers = set()
        self.data = self.load_data()
        self.p2p = p2pmod.P2PStore(self.data_dir)  # P2P order book (offers + trades)

    def load_data(self):
        if not self.chain_file.exists():
            data = {
                "name": NAME,
                "symbol": SYMBOL,
                "max_supply": core.MAX_SUPPLY_SHERU,
                "difficulty": core.DIFFICULTY,
                "target_block_time_seconds": core.TARGET_BLOCK_TIME_SECONDS,
                "difficulty_adjustment_interval": core.DIFFICULTY_ADJUSTMENT_INTERVAL,
                "halving_interval": core.HALVING_INTERVAL,
                "initial_reward": 50,
                "chain": [core.create_genesis_block()],
                "pending_transactions": [],
            }
            self.save_data(data)
            return data
        with open(self.chain_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data.setdefault("pending_transactions", [])
        if not data.get("chain"):
            data["chain"] = [core.create_genesis_block()]
        return data

    def save_data(self, data=None):
        data = data if data is not None else self.data
        with open(self.chain_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    # ---- wallets (node ke apne data-dir me) ----
    def create_wallet(self):
        # v2 scheme — address public key se banta hai (Bitcoin jaisa)
        private_key = secrets.token_hex(32)
        pub_bytes = core.privkey_to_pubkey_bytes(private_key)
        address = core.pubkey_to_address(pub_bytes)
        wallet = {
            "address": address,
            "public_key": pub_bytes.hex(),
            "private_key": private_key,
            "scheme": "v2-pubkey",
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "note": "DEMO wallet — private key ko kisi se share mat karo.",
        }
        path = self.data_dir / "wallets" / f"{address}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(wallet, f, indent=2)
        return wallet

    # ---- mining ----
    def mine(self, miner: str):
        with self.lock:
            chain = self.data["chain"]
            pending = list(self.data.get("pending_transactions", []))
            total_mined = core.get_total_mined_units(chain)
            height = len(chain)
            reward = core.block_reward_units(height, total_mined)
            if reward <= 0:
                return None, "Mining band: max supply 20,000,000 SHERU poori ho gayi."
            txs = [{
                "sender": "NETWORK",
                "receiver": miner,
                "amount": core.units_to_float(reward),
                "amount_units": reward,
                "type": "reward",
            }]
            included, skipped = core.filter_valid_pending(chain, pending, base_txs=txs)
            for tx in included:
                txs.append(tx)
            for tx, reason in skipped:
                print(f"Skip: {tx.get('sender')} ka transfer nahi liya — {reason}")
            target = core.get_target_for_height(chain, height)
            start = time.time()
            block = core.make_block(height, txs, chain[-1]["hash"],
                                   target=target, chain=chain)
            elapsed = time.time() - start
            hashrate = block.get("mining_tries", 1) / elapsed if elapsed > 0 else 0
            chain.append(block)
            self.data["pending_transactions"] = [t for t in pending if t not in included]
            self.save_data()
            line = (
                f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Block #{block['index']} | "
                f"hash={block['hash']} | nonce={block['nonce']} | "
                f"target_bits={block.get('target_bits', '?')} | "
                f"tries={block.get('mining_tries', '?')} | time={elapsed:.2f}s | "
                f"hashrate={hashrate:,.0f} H/s | reward={core.units_to_shru(reward)} SHERU | "
                f"miner={miner}\n"
            )
            with open(self.mining_log, "a", encoding="utf-8") as f:
                f.write(line)
            return block, None

    # ---- transactions (v2: ECDSA signature zaroori hai) ----
    def new_transaction(self, sender, receiver, amount,
                        signature=None, public_key=None, nonce=None):
        if not is_valid_address(sender):
            return None, "Bhejne wale ka address galat hai — 'sheru1' se shuru, kul 44 akshar hona chahiye."
        if not is_valid_address(receiver):
            return None, "Paane wale ka address galat hai — 'sheru1' se shuru, kul 44 akshar hona chahiye."
        if not isinstance(amount, (int, float)) or isinstance(amount, bool):
            return None, "Amount galat hai — number hona chahiye, jaise 10 ya 2.5."
        if len(self.data.get("pending_transactions", [])) >= MAX_PENDING_TX:
            return None, "Pending transactions bhar gaye hain — pehle mine karo, phir bhejo."
        try:
            amount_units = core.shru_to_units(amount)
        except ValueError as e:
            return None, str(e)
        if sender == receiver:
            return None, "Sender aur receiver ek hi nahi ho sakte."
        with self.lock:
            bal = core.get_balance_units(
                sender, self.data["chain"], self.data.get("pending_transactions", []))
            if bal < amount_units:
                return None, (
                    f"Balance kam hai: {sender} ke paas "
                    f"{core.units_to_shru(bal)} SHERU hai, {amount} SHERU chahiye."
                )
            if signature and public_key and nonce is not None:
                # client ne khud sign karke bheja (sheru.py sign-tx)
                try:
                    nonce = int(nonce)
                except (TypeError, ValueError):
                    return None, "Nonce galat hai — number hona chahiye."
                tx = {
                    "sender": sender,
                    "receiver": receiver,
                    "amount": core.units_to_float(amount_units),
                    "amount_units": amount_units,
                    "type": "transfer",
                    "public_key": public_key,
                    "signature": signature,
                    "nonce": nonce,
                }
                ok, err = core.verify_transfer_tx(
                    tx, chain=self.data["chain"],
                    pending=self.data.get("pending_transactions", []))
                if not ok:
                    return None, f"Signature verify nahi hui — {err}"
            else:
                # wallet file is node par hai to node hi sign kar dega
                # (web wallet ka rasta — wallet node par hi bana tha)
                wallet_path = self.data_dir / "wallets" / f"{sender}.json"
                if not wallet_path.exists():
                    return None, ("Signature nahi hai aur sender wallet is node par nahi hai — "
                                  "sheru.py sign-tx se sign karke signature, public_key aur nonce bhejo.")
                w = json.loads(wallet_path.read_text(encoding="utf-8"))
                pub_hex = w.get("public_key") or core.privkey_to_pubkey_bytes(w["private_key"]).hex()
                tx_nonce = core.sender_transfer_count(
                    self.data["chain"], sender, self.data.get("pending_transactions", []))
                sig_hex = core.sign_transfer(w["private_key"], sender, receiver,
                                             amount_units, tx_nonce)
                tx = {
                    "sender": sender,
                    "receiver": receiver,
                    "amount": core.units_to_float(amount_units),
                    "amount_units": amount_units,
                    "type": "transfer",
                    "public_key": pub_hex,
                    "signature": sig_hex,
                    "nonce": tx_nonce,
                }
            self.data["pending_transactions"].append(tx)
            self.save_data()
            return tx, None

    # ---- peers / consensus ----
    def register_nodes(self, nodes):
        added = []
        for node in nodes:
            if len(self.peers) >= MAX_PEERS:
                break
            parsed = urlparse(str(node).strip())
            if parsed.scheme and parsed.netloc:
                url = f"{parsed.scheme}://{parsed.netloc}"
                if url not in self.peers:
                    self.peers.add(url)
                    added.append(url)
        return added

    def resolve_conflicts(self):
        """Sabse lambi VALID chain apnao. Returns (replaced, new_length, checked)."""
        with self.lock:
            best_chain = None
            best_len = len(self.data["chain"])
            checked = 0
            for peer in sorted(self.peers):
                try:
                    req = urllib.request.Request(peer + "/chain", method="GET")
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        payload = json.loads(resp.read().decode("utf-8"))
                    checked += 1
                except Exception:
                    continue
                peer_chain = payload.get("chain", [])
                if len(peer_chain) <= best_len:
                    continue
                valid, _errs = core.validate_chain(peer_chain)
                if not valid:
                    continue
                best_chain = peer_chain
                best_len = len(peer_chain)
            if best_chain is not None:
                self.data["chain"] = best_chain
                # jo pending tx ab chain me hain, unhe pending se hatao
                confirmed = set()
                for b in best_chain:
                    for tx in b.get("transactions", []):
                        confirmed.add(json.dumps(tx, sort_keys=True))
                self.data["pending_transactions"] = [
                    t for t in self.data.get("pending_transactions", [])
                    if json.dumps(t, sort_keys=True) not in confirmed
                ]
                self.save_data()
                return True, best_len, checked
            return False, len(self.data["chain"]), checked

    def info(self):
        chain = self.data["chain"]
        total_mined = core.get_total_mined_units(chain)
        height = len(chain)
        return {
            "name": NAME,
            "symbol": SYMBOL,
            "max_supply": core.MAX_SUPPLY_SHERU,
            "blocks": height,
            "total_mined": core.units_to_shru(total_mined),
            "total_mined_units": total_mined,
            "remaining": core.units_to_shru(core.MAX_SUPPLY_UNITS - total_mined),
            "difficulty": core.target_bits(core.get_target_for_height(chain, height)) // 4,
            "target_bits": core.target_bits(core.get_target_for_height(chain, height)),
            "expected_block_time_seconds": round(core.expected_block_seconds(
                core.get_target_for_height(chain, height))),
            "signatures_required_from_block": core.MIGRATION_HEIGHT,
            "key_registry_wallets": len(core.load_key_registry()),
            "target_block_time_seconds": core.TARGET_BLOCK_TIME_SECONDS,
            "next_reward": core.units_to_shru(core.block_reward_units(height, total_mined)),
            "next_halving_at_block": ((height // core.HALVING_INTERVAL) + 1) * core.HALVING_INTERVAL,
            "next_difficulty_adjustment_at_block": (
                (height // core.DIFFICULTY_ADJUSTMENT_INTERVAL) + 1
            ) * core.DIFFICULTY_ADJUSTMENT_INTERVAL,
            "pending_transactions": len(self.data.get("pending_transactions", [])),
            "chain_valid": core.validate_chain(chain)[0],
            "last_block_hash": chain[-1]["hash"] if chain else None,
            "peers": sorted(self.peers),
            "value_note": "Sheru Bit ki market value abhi 0 hai — ye learning/demo network hai.",
            "bonding_curve": curve.current_state(self.curve_log),
            "p2p": self.p2p.summary(),
            "p2p_safety_rule": p2pmod.SAFETY_RULE,
        }


def make_handler(state: NodeState, port: int):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # terminal saaf rakho

        def _send_json(self, payload, status=200):
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self._send_json({})

        def _read_body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                return {"_too_big": True}
            if not length:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            try:
                return json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                return {"_bad_json": True}

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if path in ("/", "/info"):
                info = state.info()
                info["node"] = f"http://127.0.0.1:{port}"
                info["endpoints"] = [
                    "GET /chain", "GET /info", "GET /balance?address=...",
                    "GET /pending", "GET /validate", "GET /nodes",
                    "GET /curve/price", "GET /curve/trades",
                    "GET /p2p/offers", "GET /p2p/trades",
                    "POST /wallet/new", "POST /mine",
                    "POST /transactions/new", "POST /nodes/register",
                    "POST /curve/trade",
                    "POST /p2p/offers", "POST /p2p/offers/cancel",
                    "POST /p2p/trades/new", "POST /p2p/trades/cancel",
                    "POST /p2p/trades/pay", "POST /p2p/trades/release",
                    "GET /nodes/resolve",
                ]
                self._send_json(info)
            elif path == "/chain":
                self._send_json({
                    "name": NAME, "symbol": SYMBOL,
                    "max_supply": core.MAX_SUPPLY_SHERU,
                    "chain": state.data["chain"],
                    "pending_transactions": state.data.get("pending_transactions", []),
                    "length": len(state.data["chain"]),
                })
            elif path == "/balance":
                address = (qs.get("address") or [""])[0]
                if not is_valid_address(address):
                    self._send_json({"error": "Address galat hai — 'sheru1' se shuru, kul 44 akshar hona chahiye."}, 400)
                    return
                bal = core.get_balance_units(address, state.data["chain"],
                                             state.data.get("pending_transactions", []))
                self._send_json({"address": address,
                                 "balance": core.units_to_shru(bal),
                                 "balance_units": bal})
            elif path == "/pending":
                self._send_json({"pending_transactions":
                                 state.data.get("pending_transactions", [])})
            elif path == "/validate":
                valid, errors = core.validate_chain(state.data["chain"])
                self._send_json({"valid": valid, "errors": errors,
                                 "blocks": len(state.data["chain"])})
            elif path == "/nodes":
                self._send_json({"nodes": sorted(state.peers)})
            elif path == "/curve/price":
                self._send_json(curve.current_state(state.curve_log))
            elif path == "/curve/trades":
                self._send_json({"trades": curve.load_trades(state.curve_log),
                                 "note": "Sirf asli demo trades — koi fake volume nahi."})
            elif path == "/nodes/resolve":
                replaced, length, checked = state.resolve_conflicts()
                self._send_json({"replaced": replaced, "length": length,
                                 "peers_checked": checked,
                                 "message": ("Chain sync ho gayi — lambi valid chain apna li."
                                             if replaced else
                                             "Meri chain hi sabse lambi/sahi hai — kuch badla nahi.")})
            elif path == "/p2p/offers":
                state.p2p.refresh_statuses(state.data["chain"])
                self._send_json({"offers": state.p2p.open_offers(),
                                 "safety_rule": p2pmod.SAFETY_RULE,
                                 "note": "Offer sirf listing hai — coin seller ke wallet me hi rehta hai, transfer tabhi hota hai jab trade complete ho."})
            elif path == "/p2p/trades":
                state.p2p.refresh_statuses(state.data["chain"])
                self._send_json({"trades": state.p2p.data["trades"],
                                 "summary": state.p2p.summary(),
                                 "safety_rule": p2pmod.SAFETY_RULE})
            else:
                self._send_json({"error": f"Unknown endpoint: {path}"}, 404)

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_body()
            if body.get("_bad_json"):
                self._send_json({"error": "Galat JSON body."}, 400)
                return
            if body.get("_too_big"):
                self._send_json({"error": "Request bahut badi hai — 10 KB se zyada nahi bhej sakte."}, 413)
                return
            if path == "/wallet/new":
                wallet = state.create_wallet()
                self._send_json({
                    "address": wallet["address"],
                    "public_key": wallet["public_key"],
                    "private_key": wallet["private_key"],
                    "warning": "Private key ko sambhal kar rakho, kisi ko mat do. Ye ek baar dikh rahi hai.",
                }, 201)
            elif path == "/mine":
                miner = body.get("miner") or ""
                if not is_valid_address(miner):
                    self._send_json({"error": "Miner address galat hai — 'sheru1' se shuru, kul 44 akshar hona chahiye."}, 400)
                    return
                block, err = state.mine(miner)
                if err:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": f"Block #{block['index']} MIL GAYA!",
                                 "block": block,
                                 "total_blocks": len(state.data["chain"])})
            elif path == "/transactions/new":
                sender = body.get("sender") or ""
                receiver = body.get("receiver") or ""
                amount = body.get("amount")
                if not sender or not receiver or amount is None:
                    self._send_json({"error": "sender, receiver aur amount — teeno chahiye."}, 400)
                    return
                tx, err = state.new_transaction(
                    sender, receiver, amount,
                    signature=body.get("signature"),
                    public_key=body.get("public_key"),
                    nonce=body.get("nonce"))
                if err:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": "Transaction sign karke pending me daal di gayi — agle block mine hote hi confirm hogi.",
                                 "transaction": tx})
            elif path == "/nodes/register":
                nodes = body.get("nodes") or []
                if not isinstance(nodes, list) or not nodes:
                    self._send_json({"error": "nodes chahiye: {\"nodes\": [\"http://127.0.0.1:5001\"]}"}, 400)
                    return
                added = state.register_nodes(nodes)
                self._send_json({"message": f"{len(added)} peer jud gaya.",
                                 "total_nodes": sorted(state.peers)})
            elif path == "/p2p/offers":
                # Sell offer banao — signed honi chahiye (client signature ya node par wallet)
                seller = body.get("seller") or ""
                amount = body.get("amount")
                price = body.get("price_usd") or body.get("price")
                methods = body.get("payment_methods") or ["UPI"]
                if not seller or amount is None or price is None:
                    self._send_json({"error": "seller, amount aur price_usd — teeno chahiye."}, 400)
                    return
                try:
                    amount_units = core.shru_to_units(amount)
                except ValueError as e:
                    self._send_json({"error": str(e)}, 400)
                    return
                with state.lock:
                    offer, err = state.p2p.create_offer(
                        seller, amount_units, price, methods,
                        state.data["chain"], state.data_dir / "wallets",
                        signature=body.get("signature"),
                        public_key=body.get("public_key"))
                if err:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": "Sell offer ban gayi — coin abhi bhi tumhare wallet me hai.",
                                 "offer": offer})
            elif path == "/p2p/offers/cancel":
                offer_id = body.get("offer_id") or ""
                seller = body.get("seller") or ""
                if not offer_id or not seller:
                    self._send_json({"error": "offer_id aur seller chahiye."}, 400)
                    return
                with state.lock:
                    ok, err = state.p2p.cancel_offer(offer_id, seller)
                if not ok:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": "Offer cancel ho gayi."})
            elif path == "/p2p/trades/new":
                offer_id = body.get("offer_id") or ""
                buyer = body.get("buyer") or ""
                if not offer_id or not buyer:
                    self._send_json({"error": "offer_id aur buyer chahiye."}, 400)
                    return
                with state.lock:
                    trade, err = state.p2p.create_trade(offer_id, buyer)
                if err:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": "Trade ban gayi — ab buyer payment kare (UPI), phir seller coin bhejega. PEHLE PAISA, PHIR COIN.",
                                 "trade": trade})
            elif path == "/p2p/trades/cancel":
                trade_id = body.get("trade_id") or ""
                who = body.get("who") or body.get("buyer") or body.get("seller") or ""
                if not trade_id or not who:
                    self._send_json({"error": "trade_id aur who (buyer/seller address) chahiye."}, 400)
                    return
                with state.lock:
                    ok, err = state.p2p.cancel_trade(trade_id, who)
                if not ok:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": "Trade cancel ho gayi — offer wapas khul gayi."})
            elif path == "/p2p/trades/pay":
                trade_id = body.get("trade_id") or ""
                buyer = body.get("buyer") or ""
                ref = body.get("payment_ref") or ""
                method = body.get("payment_method") or "UPI"
                if not trade_id or not buyer:
                    self._send_json({"error": "trade_id aur buyer chahiye."}, 400)
                    return
                with state.lock:
                    ok, err = state.p2p.mark_paid(trade_id, buyer, ref, method)
                if not ok:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": "Payment confirm ho gayi — ab seller coin bhejega. Agle block mine hote hi trade complete hogi.",
                                 "trade": state.p2p.get_trade(trade_id)})
            elif path == "/p2p/trades/release":
                trade_id = body.get("trade_id") or ""
                if not trade_id:
                    self._send_json({"error": "trade_id chahiye."}, 400)
                    return
                with state.lock:
                    trade = state.p2p.get_trade(trade_id)
                    if not trade:
                        self._send_json({"error": "Trade nahi mili."}, 400)
                        return
                    tx, err = p2pmod.build_release_tx(
                        trade, state.data["chain"],
                        state.data.get("pending_transactions", []),
                        state.data_dir / "wallets",
                        signature=body.get("signature"),
                        public_key=body.get("public_key"),
                        nonce=body.get("nonce"))
                    if err:
                        self._send_json({"error": err}, 400)
                        return
                    state.data["pending_transactions"].append(tx)
                    state.p2p.mark_released(trade, tx)
                    state.save_data()
                self._send_json({"message": "Coin bhej diya (signed transfer pending me) — agle block mine hote hi trade complete hogi.",
                                 "transaction": tx,
                                 "trade": state.p2p.get_trade(trade_id)})
            elif path == "/curve/trade":
                kind = body.get("type") or ""
                amount = body.get("amount")
                if kind not in ("buy", "sell") or amount is None:
                    self._send_json({"error": "type 'buy' ya 'sell' aur amount chahiye: {\"type\": \"buy\", \"amount\": 10}"}, 400)
                    return
                with state.lock:
                    trade, err = curve.record_trade(state.curve_log, kind, amount)
                if err:
                    self._send_json({"error": err}, 400)
                    return
                self._send_json({"message": f"Demo trade ho gayi — {kind} {amount} SHERU.",
                                 "trade": trade,
                                 "curve": curve.current_state(state.curve_log),
                                 "warning": "Demo credits se hai — real dollar trading nahi hai."})
            else:
                self._send_json({"error": f"Unknown endpoint: {path}"}, 404)

    return Handler


def main():
    parser = argparse.ArgumentParser(description="Sheru Bit public node — stdlib only, koi paisa nahi.")
    parser.add_argument("--port", type=int, default=5000, help="Port (default 5000)")
    parser.add_argument("--host", default="127.0.0.1", help="Host (default 127.0.0.1)")
    parser.add_argument("--data-dir", default=str(BASE_DIR),
                        help="Chain/wallet data folder (default: sheru-bit folder)")
    args = parser.parse_args()
    state = NodeState(Path(args.data_dir))
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state, args.port))
    print(f"Sheru Bit node chal raha hai: http://{args.host}:{args.port}")
    print(f"Data dir: {state.data_dir}")
    print(f"Blocks: {len(state.data['chain'])} | "
          f"Total mined: {core.units_to_shru(core.get_total_mined_units(state.data['chain']))} SHERU")
    print("Endpoints: /chain /info /balance /mine /transactions/new /nodes/register /nodes/resolve /curve/price /curve/trades /curve/trade")
    print("Band karne ke liye Ctrl+C dabao.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nNode band ho gaya.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
