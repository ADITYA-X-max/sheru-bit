#!/usr/bin/env python3
"""
Sheru Bit — P2P Buy/Sell order book (LocalBitcoins jaisa, Bitcoin ke shuru wala tareeka)
=========================================================================================
- Sell offers ki list: kitne SHERU, kis daam par, payment ka tareeka (UPI).
- Trade flow: Buyer offer chune -> seller ko payment kare (UPI/bank, REAL paisa)
  -> payment milne ke BAAD seller chain par SHERU bhejega -> trade record hoga.
- SAFETY RULE (har jagah likha hai): PEHLE PAISA, PHIR COIN.
  Seller tabhi coin bhejega jab payment mil jaye. Release se pehle payment
  zaroori hai — code ye rule enforce karta hai.
- Offer sirf LISTING hai — coin wallet me hi rehta hai, transfer tabhi hota
  hai jab trade complete ho. Offer banane se balance nahi badalta.
- Koi escrow nahi hai (abhi) — isliye buyer ko bhi warning hai: chhoti
  rakam se shuru karo, pehle seller ko check karo. Buyer aane ki koi
  guarantee nahi hai.
- Koi fake buyer, fake trade, fake volume nahi — 0 real trades hai to 0 hi likha hai.

Offer sign hoti hai (ECDSA secp256k1, transfer jaisi hi) — koi dusre ke naam
par offer nahi bana sakta. Trade ka status: created -> paid -> released
-> completed (completed tabhi jab release wali transaction chain me mile).
"""

import hashlib
import json
import sys
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import sheru as core

OFFER_MSG_PREFIX = "SHERU-OFFER-v1"
ALLOWED_PAYMENTS = {"UPI", "BANK"}
SAFETY_RULE = "PEHLE PAISA, PHIR COIN — seller payment milne ke baad hi coin bhejega."


def offer_message(seller, amount_units, price_usd_str, created_at):
    return (f"{OFFER_MSG_PREFIX}|{seller}|{int(amount_units)}|"
            f"{price_usd_str}|{created_at}").encode("utf-8")


def sign_offer(priv_hex, seller, amount_units, price_usd_str, created_at):
    digest = hashlib.sha256(
        offer_message(seller, amount_units, price_usd_str, created_at)).digest()
    return core.sign_digest(priv_hex, digest).hex()


def offer_id_for(seller, amount_units, price_usd_str, created_at, signature, salt=None):
    """Offer ID — salt ke saath, taaki ek hi second me bani do ek jaisi
    offers ki ID bhi alag ho (pehle salt nahi tha to ID takra jati thi)."""
    import secrets
    salt = salt or secrets.token_hex(4)
    raw = f"{seller}|{amount_units}|{price_usd_str}|{created_at}|{signature}|{salt}".encode("utf-8")
    return "OFFER-" + hashlib.sha256(raw).hexdigest()[:12]


def trade_id_for(offer_id, buyer, created_at, salt=None):
    """Trade ID — salt ke saath, taaki ek hi second me bane do trades
    ki ID alag ho."""
    import secrets
    salt = salt or secrets.token_hex(4)
    raw = f"{offer_id}|{buyer}|{created_at}|{salt}".encode("utf-8")
    return "TRADE-" + hashlib.sha256(raw).hexdigest()[:12]


def parse_price(price):
    """Price ko Decimal string me badlo — $0.001 jaisi keemat ke liye.
    Returns (price_str, price_decimal) ya ValueError."""
    try:
        d = Decimal(str(price))
    except (InvalidOperation, ValueError):
        raise ValueError(f"Daam galat hai: {price}")
    if d <= 0:
        raise ValueError("Daam 0 se bada hona chahiye.")
    if d > Decimal("1000"):
        raise ValueError("Daam bahut zyada hai — $1000/SHERU se upar nahi.")
    # 6 decimal tak, bina faltu zero ke
    price_str = format(d.normalize(), "f")
    return price_str, d


def verify_offer_signature(offer):
    """Offer ki signature + public key binding check karo. Returns (ok, error)."""
    seller = offer.get("seller")
    if not core.is_valid_address(seller):
        return False, "Seller address galat hai."
    sig_hex = offer.get("signature", "")
    pub_hex = offer.get("public_key", "")
    if not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return False, "Offer par signature nahi hai."
    if not isinstance(pub_hex, str) or len(pub_hex) != 66:
        return False, "Offer par public key nahi hai."
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return False, "Signature ya public key hex nahi hai."
    registry = core.load_key_registry()
    if seller in registry:
        if registry[seller].lower() != pub_hex.lower():
            return False, "Public key is address ki registered key se nahi milti."
    else:
        if core.pubkey_to_address(pub_bytes) != seller:
            return False, "Public key se bana address seller se nahi milta."
    digest = hashlib.sha256(offer_message(
        seller, offer["amount_units"], offer["price_usd"],
        offer["created_at"])).digest()
    if not core.verify_digest(pub_bytes, digest, sig_bytes):
        return False, "Offer ki signature verify nahi hui."
    return True, ""


class P2PStore:
    """Order book + trades — ek JSON file me (node ke data-dir me)."""

    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.file = self.data_dir / "p2p_orders.json"
        self.data = self._load()

    def _load(self):
        if not self.file.exists():
            return {"offers": [], "trades": []}
        try:
            data = json.loads(self.file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {"offers": [], "trades": []}
        data.setdefault("offers", [])
        data.setdefault("trades", [])
        return data

    def save(self):
        self.file.write_text(json.dumps(self.data, indent=2, ensure_ascii=False),
                             encoding="utf-8")

    # ---------- offers ----------
    def open_offers(self):
        return [o for o in self.data["offers"] if o.get("status") == "open"]

    def get_offer(self, offer_id):
        for o in self.data["offers"]:
            if o.get("id") == offer_id:
                return o
        return None

    def reserved_units(self, seller):
        """Seller ke kitne SHERU open offers + active trades me bandhe hain."""
        reserved = 0
        for o in self.data["offers"]:
            if o.get("seller") == seller and o.get("status") in ("open", "trading"):
                reserved += int(o.get("amount_units", 0))
        return reserved

    def create_offer(self, seller, amount_units, price_usd, payment_methods,
                     chain, wallets_dir, signature=None, public_key=None,
                     created_at=None):
        """Sell offer banao. Balance check: balance - reserved >= amount.
        Signature di ho to verify karo, warna wallet file se sign karo.
        Returns (offer_dict, error_str_or_None)."""
        if not core.is_valid_address(seller):
            return None, "Seller address galat hai."
        try:
            amount_units = int(amount_units)
        except (TypeError, ValueError):
            return None, "Amount number hona chahiye."
        if amount_units <= 0:
            return None, "Amount 0 se bada hona chahiye."
        try:
            price_str, price_dec = parse_price(price_usd)
        except ValueError as e:
            return None, str(e)
        methods = [str(m).upper() for m in (payment_methods or ["UPI"])]
        if not methods or any(m not in ALLOWED_PAYMENTS for m in methods):
            return None, f"Payment tareeka galat hai — sirf {sorted(ALLOWED_PAYMENTS)} allowed hain."
        created_at = created_at or time.strftime("%Y-%m-%d %H:%M:%S")
        # balance check — chain + already reserved
        bal = core.get_balance_units(seller, chain)
        if bal - self.reserved_units(seller) < amount_units:
            return None, (f"Balance kam hai: {seller} ke paas "
                          f"{core.units_to_shru(bal)} SHERU hai, usme se "
                          f"{core.units_to_shru(self.reserved_units(seller))} SHERU "
                          f"pehle se offer me bandhe hain.")
        if signature and public_key:
            offer = self._build_offer(seller, amount_units, price_str, price_dec,
                                      methods, created_at, public_key, signature)
            ok, err = verify_offer_signature(offer)
            if not ok:
                return None, f"Offer ki signature verify nahi hui — {err}"
        else:
            wallet_path = Path(wallets_dir) / f"{seller}.json"
            if not wallet_path.exists():
                return None, ("Signature nahi hai aur seller wallet yahan nahi hai — "
                              "offer ko sign karke signature + public_key bhejo.")
            w = json.loads(wallet_path.read_text(encoding="utf-8"))
            pub_hex = w.get("public_key") or core.privkey_to_pubkey_bytes(
                w["private_key"]).hex()
            sig_hex = sign_offer(w["private_key"], seller, amount_units,
                                 price_str, created_at)
            offer = self._build_offer(seller, amount_units, price_str, price_dec,
                                      methods, created_at, pub_hex, sig_hex)
        self.data["offers"].append(offer)
        self.save()
        return offer, None

    def _build_offer(self, seller, amount_units, price_str, price_dec,
                     methods, created_at, public_key, signature):
        total = price_dec * Decimal(amount_units) / Decimal(core.UNIT)
        offer = {
            "id": offer_id_for(seller, amount_units, price_str, created_at, signature),
            "seller": seller,
            "amount_units": amount_units,
            "amount": core.units_to_float(amount_units),
            "price_usd": price_str,
            "total_usd": format(total.normalize(), "f"),
            "payment_methods": methods,
            "status": "open",
            "created_at": created_at,
            "public_key": public_key,
            "signature": signature,
            "safety_rule": SAFETY_RULE,
        }
        return offer

    def cancel_offer(self, offer_id, seller):
        offer = self.get_offer(offer_id)
        if not offer:
            return False, "Offer nahi mili."
        if offer.get("seller") != seller:
            return False, "Sirf seller hi apni offer cancel kar sakta hai."
        if offer.get("status") != "open":
            return False, f"Offer cancel nahi ho sakti — status hai '{offer.get('status')}'."
        offer["status"] = "cancelled"
        self.save()
        return True, ""

    # ---------- trades ----------
    def get_trade(self, trade_id):
        for t in self.data["trades"]:
            if t.get("id") == trade_id:
                return t
        return None

    def create_trade(self, offer_id, buyer):
        offer = self.get_offer(offer_id)
        if not offer:
            return None, "Offer nahi mili."
        if offer.get("status") != "open":
            return None, f"Offer khareedne layak nahi hai — status hai '{offer.get('status')}'."
        if not core.is_valid_address(buyer):
            return None, "Buyer address galat hai."
        if buyer == offer.get("seller"):
            return None, "Apni khud ki offer nahi khareed sakte."
        created_at = time.strftime("%Y-%m-%d %H:%M:%S")
        trade = {
            "id": trade_id_for(offer_id, buyer, created_at),
            "offer_id": offer_id,
            "seller": offer["seller"],
            "buyer": buyer,
            "amount_units": offer["amount_units"],
            "amount": offer["amount"],
            "price_usd": offer["price_usd"],
            "total_usd": offer["total_usd"],
            "payment_methods": offer["payment_methods"],
            "status": "created",
            "created_at": created_at,
            "payment_ref": None,
            "payment_method": None,
            "release_tx": None,
            "completed_block": None,
            "safety_rule": SAFETY_RULE,
        }
        offer["status"] = "trading"
        self.data["trades"].append(trade)
        self.save()
        return trade, None

    def cancel_trade(self, trade_id, who):
        trade = self.get_trade(trade_id)
        if not trade:
            return False, "Trade nahi mili."
        if who not in (trade.get("buyer"), trade.get("seller")):
            return False, "Sirf buyer ya seller hi trade cancel kar sakta hai."
        if trade.get("status") != "created":
            return False, (f"Trade cancel nahi ho sakti — status hai "
                           f"'{trade.get('status')}'. Payment ho gayi ho to cancel nahi hoti.")
        trade["status"] = "cancelled"
        offer = self.get_offer(trade["offer_id"])
        if offer and offer.get("status") == "trading":
            offer["status"] = "open"
        self.save()
        return True, ""

    def mark_paid(self, trade_id, buyer, payment_ref, payment_method):
        """Buyer ne payment kar di — UPI ref ke saath. Ab seller coin bhejega."""
        trade = self.get_trade(trade_id)
        if not trade:
            return False, "Trade nahi mili."
        if trade.get("buyer") != buyer:
            return False, "Sirf buyer hi payment confirm kar sakta hai."
        if trade.get("status") != "created":
            return False, (f"Payment is trade par nahi ho sakti — status hai "
                           f"'{trade.get('status')}'.")
        if not payment_ref or not str(payment_ref).strip():
            return False, "Payment reference (UPI ref / transaction ID) chahiye — bina iske payment mani nahi jayegi."
        method = str(payment_method or "").upper()
        if method not in trade.get("payment_methods", []):
            return False, f"Payment tareeka galat hai — is offer par {trade.get('payment_methods')} allowed hain."
        trade["status"] = "paid"
        trade["payment_ref"] = str(payment_ref).strip()
        trade["payment_method"] = method
        self.save()
        return True, ""

    def mark_released(self, trade, release_tx):
        """Seller ne coin bhej diya (signed transfer pending me)."""
        trade["status"] = "released"
        trade["release_tx"] = release_tx
        self.save()

    def refresh_statuses(self, chain):
        """Chain scan karo — jis trade ki release tx chain me mil gayi,
        use completed kar do (block number ke saath)."""
        changed = False
        confirmed = {}
        for block in chain:
            for tx in block.get("transactions", []):
                if tx.get("type") != "transfer":
                    continue
                key = (tx.get("sender"), tx.get("receiver"),
                       int(tx.get("amount_units", 0)), tx.get("nonce"))
                confirmed[key] = block.get("index")
        for trade in self.data["trades"]:
            if trade.get("status") != "released" or not trade.get("release_tx"):
                continue
            rt = trade["release_tx"]
            key = (rt.get("sender"), rt.get("receiver"),
                   int(rt.get("amount_units", 0)), rt.get("nonce"))
            if key in confirmed:
                trade["status"] = "completed"
                trade["completed_block"] = confirmed[key]
                offer = self.get_offer(trade["offer_id"])
                if offer:
                    offer["status"] = "filled"
                changed = True
        if changed:
            self.save()
        return changed

    def summary(self):
        open_offers = self.open_offers()
        trades = self.data["trades"]
        return {
            "open_offers": len(open_offers),
            "total_offers": len(self.data["offers"]),
            "trades_total": len(trades),
            "trades_completed": sum(1 for t in trades if t.get("status") == "completed"),
            "trades_active": sum(1 for t in trades if t.get("status") in ("created", "paid", "released")),
            "real_trades_completed": sum(1 for t in trades if t.get("status") == "completed"),
            "note": "0 real trades hai to 0 hi likha hai — koi fake trade nahi.",
        }


def build_release_tx(trade, chain, pending, wallets_dir,
                     signature=None, public_key=None, nonce=None):
    """Trade ki release transaction banao — sirf tab jab status 'paid' ho.
    Seller ki wallet file se sign hoga, ya client ki di hui signature se.
    Returns (tx_dict, error_str_or_None). Coin tabhi bhejta hai jab paisa mil gaya ho."""
    if trade.get("status") != "paid":
        return None, (f"Coin abhi nahi bhej sakte — trade ki status hai "
                      f"'{trade.get('status')}'. Pehle buyer payment kare (status 'paid'), tabhi release hoga. "
                      f"{SAFETY_RULE}")
    seller = trade["seller"]
    buyer = trade["buyer"]
    amount_units = int(trade["amount_units"])
    if signature and public_key and nonce is not None:
        tx = {
            "sender": seller, "receiver": buyer,
            "amount": core.units_to_float(amount_units),
            "amount_units": amount_units, "type": "transfer",
            "public_key": public_key, "signature": signature, "nonce": int(nonce),
        }
        ok, err = core.verify_transfer_tx(tx, chain=chain, pending=pending)
        if not ok:
            return None, f"Release ki signature verify nahi hui — {err}"
        return tx, None
    wallet_path = Path(wallets_dir) / f"{seller}.json"
    if not wallet_path.exists():
        return None, ("Seller wallet yahan nahi hai — release ke liye seller ko "
                      "khud sign karke signature, public_key aur nonce bhejna hoga.")
    tx = core.build_signed_tx(seller, buyer, amount_units, chain, pending)
    ok, err = core.verify_transfer_tx(tx, chain=chain, pending=pending)
    if not ok:
        return None, f"Release ki signature verify nahi hui — {err}"
    return tx, None


# ---------- CLI (chhota, offer dekhne/banane ke liye) ----------
def _cli():
    import argparse
    p = argparse.ArgumentParser(prog="p2p_orders.py",
                                description="Sheru Bit P2P order book — LocalBitcoins jaisa.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list-offers", help="Khuli sell offers dikhao")
    sub.add_parser("list-trades", help="Saari trades dikhao")
    sub.add_parser("summary", help="Order book ka summary dikhao")
    c = sub.add_parser("create-offer", help="Sell offer banao (wallet file se sign hoga)")
    c.add_argument("--seller", required=True)
    c.add_argument("--amount", required=True, help="Kitne SHERU, jaise 100")
    c.add_argument("--price", required=True, help="Daam $/SHERU, jaise 0.001")
    c.add_argument("--payment", default="UPI", help="UPI ya BANK (default UPI)")
    args = p.parse_args()
    store = P2PStore(BASE_DIR)
    if args.cmd == "list-offers":
        offers = store.open_offers()
        print(f"Khuli offers: {len(offers)}")
        for o in offers:
            print(f"  {o['id']} | {o['amount']} SHERU @ ${o['price_usd']}/SHERU "
                  f"= ${o['total_usd']} | {','.join(o['payment_methods'])} | seller {o['seller']}")
        return 0
    if args.cmd == "list-trades":
        print(f"Trades: {len(store.data['trades'])}")
        for t in store.data["trades"]:
            print(f"  {t['id']} | {t['amount']} SHERU @ ${t['price_usd']} "
                  f"| {t['status']} | buyer {t['buyer'][:14]}... | pay ref: {t.get('payment_ref')}")
        return 0
    if args.cmd == "summary":
        print(json.dumps(store.summary(), indent=2))
        return 0
    if args.cmd == "create-offer":
        data = core.load_data()
        try:
            amount_units = core.shru_to_units(args.amount)
        except ValueError as e:
            print(f"Galti: {e}")
            return 1
        offer, err = store.create_offer(args.seller, amount_units, args.price,
                                        [args.payment], data["chain"], BASE_DIR / "wallets")
        if err:
            print(f"Galti: {err}")
            return 1
        print("Offer ban gayi!")
        print(json.dumps(offer, indent=2))
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
