#!/usr/bin/env python3
"""
Sheru Bit (SHERU) — Bonding-curve exchange (DEMO)
==================================================
Ye ek simple bonding curve hai — isse Sheru Bit ki keemat ka tareeka
samajh aata hai: jitne zyada log khareedein, keemat utni badhe; bechne
par keemat ghate. Ye Bitcoin jaisi exchange trading ka demo hai, asli
exchange listing NAHI hai.

Formula (sab kuch khula hua, koi chhupa hua hisaab nahi):
    price = P0 + K x net_sold
    P0 = $0.001 per SHERU (pehli trade par shuruwaati keemat)
    K  = $0.0001 per SHERU (har 1 SHERU net khareed par keemat $0.0001 badhti hai)
    net_sold = curve se kul khareede gaye SHERU - kul beche gaye SHERU
    Keemat kabhi P0 ($0.001) se neeche nahi jati.

Sach — pehle padh lo:
- Trading abhi shuru nahi hui hai, isliye aaj ki keemat $0.00 hai.
  Pehli demo trade hote hi keemat $0.001 se chalu hogi.
- Ye DEMO trading hai (demo credits se). Real dollar me khareedna/bechna
  abhi possible NAHI hai — uske liye exchange listing + liquidity +
  18+ KYC chahiye, jo abhi nahi hai. Demo trade se chain ka balance
  nahi badalta — ye sirf price curve ka demo hai.
- Sirf ASLI trades ginni jati hain — har trade trades_log.json me likhi
  jati hai. Koi fake volume, fake price history ya fake traders nahi.
- Daam badhne ki koi guarantee nahi hai — daam demand ke saath curve
  se badhta hai, aur bechne par ghatta hai.
"""

import json
import time
from pathlib import Path

# Curve ke fixed numbers — ye badle nahi jayenge, isiliye keemat ka hisaab
# koi bhi khud dobara laga sakta hai.
P0_USD = 0.001        # shuruwaati keemat per SHERU (pehli trade par)
K_USD_PER_SHERU = 0.0001  # har 1 SHERU net khareed par keemat itni badhegi
MAX_TRADE_SHERU = 1_000_000  # ek trade me itne se zyada SHERU nahi
MAX_SUPPLY_SHERU = 20_000_000  # hard cap — isse zyada kabhi nahi


def price_for_net_sold(net_sold: float) -> float:
    """net_sold SHERU ke baad 1 SHERU ki keemat (USD, demo reference)."""
    net_sold = max(0.0, float(net_sold))
    return round(P0_USD + K_USD_PER_SHERU * net_sold, 6)


def load_trades(log_path: Path) -> list:
    """trades_log.json padho — nahi hai to khaali list (0 trades)."""
    log_path = Path(log_path)
    if not log_path.exists():
        return []
    try:
        data = json.loads(log_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    return data if isinstance(data, list) else []


def save_trades(log_path: Path, trades: list) -> None:
    Path(log_path).write_text(
        json.dumps(trades, indent=2, ensure_ascii=False), encoding="utf-8")


def net_sold_from_trades(trades: list) -> float:
    """Kul khareede - kul beche (SHERU)."""
    net = 0.0
    for t in trades:
        if t.get("type") == "buy":
            net += float(t.get("amount_sheru", 0))
        elif t.get("type") == "sell":
            net -= float(t.get("amount_sheru", 0))
    return net


def current_state(log_path: Path) -> dict:
    """Aaj ki keemat + kul hisaab — page aur /curve/price dono yahi dikhate hain."""
    trades = load_trades(log_path)
    net = net_sold_from_trades(trades)
    total_bought = sum(float(t.get("amount_sheru", 0)) for t in trades
                       if t.get("type") == "buy")
    total_sold = sum(float(t.get("amount_sheru", 0)) for t in trades
                     if t.get("type") == "sell")
    total_volume_usd = sum(float(t.get("total_usd", 0)) for t in trades)
    return {
        "trades": len(trades),
        "net_sold_sheru": net,
        "total_bought_sheru": total_bought,
        "total_sold_sheru": total_sold,
        "total_volume_usd": round(total_volume_usd, 6),
        # Trading shuru nahi hui hai to keemat 0 dikhao — pehli trade par P0 se chalu hogi.
        "price_usd": 0.0 if not trades else price_for_net_sold(net),
        "starting_price_usd": P0_USD,
        "slope_usd_per_sheru": K_USD_PER_SHERU,
        "formula": "price = 0.001 + 0.0001 x net_sold_SHERU",
        "trading_started": bool(trades),
        "note": "Demo trading hai — real dollar me khareedna/bechna abhi possible nahi hai.",
    }


def record_trade(log_path: Path, kind: str, amount) -> tuple:
    """Ek demo trade karo aur log me likho. Returns (trade, error).

    Buy: keemat trade se pehle wali par lagti hai, phir keemat badhti hai.
    Sell: keemat trade se pehle wali par lagti hai, phir keemat ghatti hai.
    """
    if kind not in ("buy", "sell"):
        return None, "Trade ka type 'buy' ya 'sell' hona chahiye."
    if not isinstance(amount, (int, float)) or isinstance(amount, bool):
        return None, "Amount galat hai — number hona chahiye, jaise 10 ya 2.5."
    if amount <= 0:
        return None, "Amount 0 se zyada hona chahiye."
    if amount > MAX_TRADE_SHERU:
        return None, f"Ek trade me {MAX_TRADE_SHERU:,} SHERU se zyada nahi."
    log_path = Path(log_path)
    trades = load_trades(log_path)
    net = net_sold_from_trades(trades)
    if kind == "sell" and amount > net:
        return None, (
            f"Bechne ke liye itne SHERU nahi hain — curve se kul {net:,.0f} SHERU "
            f"khareede gaye hain, {amount:,.0f} bech nahi sakte."
        )
    if kind == "buy" and net + amount > MAX_SUPPLY_SHERU:
        return None, "Max supply 20,000,000 SHERU se zyada nahi khareed sakte."
    # Pehli trade se pehle keemat 0 dikhti thi; trade P0 se chalu hoti hai.
    price_before = P0_USD if not trades else price_for_net_sold(net)
    new_net = net + amount if kind == "buy" else net - amount
    price_after = price_for_net_sold(new_net)
    trade = {
        "id": len(trades) + 1,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "type": kind,
        "amount_sheru": amount,
        "price_per_sheru_usd": price_before,
        "total_usd": round(amount * price_before, 6),
        "net_sold_after_sheru": new_net,
        "price_after_usd": price_after,
        "demo": True,
    }
    trades.append(trade)
    save_trades(log_path, trades)
    return trade, None


if __name__ == "__main__":
    import sys
    log = Path(__file__).resolve().parent / "trades_log.json"
    print("Bonding curve — price = 0.001 + 0.0001 x net_sold_SHERU")
    print("Aaj ki halat:", json.dumps(current_state(log), indent=2, ensure_ascii=False))
    if len(sys.argv) > 2:
        t, err = record_trade(log, sys.argv[1], float(sys.argv[2]))
        print("Trade:", t if t else err)
        print("Nayi halat:", json.dumps(current_state(log), indent=2, ensure_ascii=False))
