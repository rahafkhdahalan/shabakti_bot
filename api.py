"""
╔══════════════════════════════════════════════════════════╗
║         api.py — FastAPI Server for Mini App             ║
║         يشتغل جنب البوت على نفس السيرفر                  ║
╚══════════════════════════════════════════════════════════╝

تشغيل:
    pip install fastapi uvicorn httpx python-dotenv
    python api.py

الـ Port الافتراضي: 8000
"""

import hashlib
import hmac
import json
import os
import time
from typing import Optional
from urllib.parse import parse_qsl

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

load_dotenv()

# ═══════════════════════════════════════════════════════════════
#  ⚙️  الإعدادات
# ═══════════════════════════════════════════════════════════════

BOT_TOKEN     = os.getenv("BOT_TOKEN",      "").strip()
OWNER_ID      = int(os.getenv("OWNER_ID",   "0").strip() or "0")
SUPPORT_URL   = os.getenv("SUPPORT_URL",    "").strip()
BRAND_NAME    = os.getenv("BRAND_NAME",     "شبكتي").strip()
CURRENCY      = os.getenv("CURRENCY_SYMBOL","₪").strip()
DB_PATH       = os.getenv("DB_PATH",        "bot_data.db").strip()
API_PORT      = int(os.getenv("API_PORT",   "8000"))
API_HOST      = os.getenv("API_HOST",       "0.0.0.0")

_raw_admins = os.getenv("ADMIN_IDS", "")
ADMIN_IDS: list = [int(x.strip()) for x in _raw_admins.split(",") if x.strip().isdigit()]
if OWNER_ID and OWNER_ID not in ADMIN_IDS:
    ADMIN_IDS.append(OWNER_ID)

# ─── استيراد قاعدة البيانات من البوت ──────────────────────────
import sys, os as _os
sys.path.insert(0, _os.path.dirname(__file__))
from bot_final import (
    Database,
    format_cards_message,
    get_buyer_display,
    parse_card_info,
)

db = Database(DB_PATH)

# ═══════════════════════════════════════════════════════════════
#  🚀  FastAPI App
# ═══════════════════════════════════════════════════════════════

app = FastAPI(title=f"{BRAND_NAME} API", version="1.0.0", docs_url="/docs")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ═══════════════════════════════════════════════════════════════
#  🔐  Auth — التحقق من initData
# ═══════════════════════════════════════════════════════════════

def _validate_init_data(init_data: str) -> dict:
    """
    يتحقق من صحة Telegram WebApp initData باستخدام HMAC-SHA256.
    يرجع بيانات المستخدم أو يرمي HTTPException 401.
    """
    if not init_data or not init_data.strip():
        raise HTTPException(401, "Missing init data")

    try:
        parsed      = dict(parse_qsl(init_data, strict_parsing=False))
        recv_hash   = parsed.pop("hash", "")
        data_string = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))

        secret_key   = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
        calc_hash    = hmac.new(secret_key, data_string.encode(), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(calc_hash, recv_hash):
            raise HTTPException(401, "Invalid signature")

        auth_date = int(parsed.get("auth_date", 0))
        if time.time() - auth_date > 86400:
            raise HTTPException(401, "Init data expired (> 24h)")

        return json.loads(parsed.get("user", "{}"))

    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(401, f"Auth error: {exc}")


def get_user(x_init_data: str = Header(...)) -> dict:
    return _validate_init_data(x_init_data)


def get_admin(x_init_data: str = Header(...)) -> dict:
    user = _validate_init_data(x_init_data)
    if user.get("id") not in ADMIN_IDS:
        raise HTTPException(403, "Admins only")
    return user


# ═══════════════════════════════════════════════════════════════
#  📦  Models
# ═══════════════════════════════════════════════════════════════

class BankOrderReq(BaseModel):
    network_id: int
    package_id: int
    quantity:   int

class StarsInvoiceReq(BaseModel):
    network_id: int
    package_id: int
    quantity:   int

class AddNetworkReq(BaseModel):
    name:       str
    identifier: str
    emoji:      str = "📶"

class AddPackageReq(BaseModel):
    name:        str
    price:       float
    stars_price: Optional[int] = None

class UpdatePriceReq(BaseModel):
    price:       Optional[float] = None
    stars_price: Optional[int]   = None


# ═══════════════════════════════════════════════════════════════
#  🌐  Public Endpoints
# ═══════════════════════════════════════════════════════════════

@app.get("/health")
def health():
    return {"ok": True, "brand": BRAND_NAME}


@app.get("/api/me")
def get_me(user: dict = Depends(get_user)):
    uid = user.get("id")
    return {
        "id":          uid,
        "username":    user.get("username"),
        "first_name":  user.get("first_name"),
        "last_name":   user.get("last_name"),
        "is_admin":    uid in ADMIN_IDS,
        "brand_name":  BRAND_NAME,
        "currency":    CURRENCY,
        "support_url": SUPPORT_URL,
    }


@app.get("/api/networks")
def list_networks(user: dict = Depends(get_user)):
    return [dict(n) for n in db.list_networks(active_only=True)]


@app.get("/api/packages/{network_id}")
def list_packages(network_id: int, user: dict = Depends(get_user)):
    return [dict(p) for p in db.get_available_packages_for_network(network_id)]


@app.post("/api/order/bank")
def create_bank_order(req: BankOrderReq, user: dict = Depends(get_user)):
    pkg = db.get_package_by_id(req.package_id)
    net = db.get_network_by_id(req.network_id)

    if not pkg or not net:
        raise HTTPException(400, "شبكة أو باقة غير صالحة")

    available = db.count_available_cards(req.network_id, req.package_id)
    if available < req.quantity:
        raise HTTPException(400, f"المتوفر فقط {available} كرت")

    total    = pkg["price"] * req.quantity
    uid      = user.get("id")
    order_id = db.create_bank_order(
        network_id      = req.network_id,
        buyer_id        = uid,
        buyer_username  = user.get("username"),
        buyer_first_name= user.get("first_name"),
        buyer_last_name = user.get("last_name"),
        package_id      = req.package_id,
        quantity        = req.quantity,
        price           = total,
    )

    return {
        "order_id":    order_id,
        "total_price": total,
        "currency":    CURRENCY,
        "support_url": SUPPORT_URL,
        "network_name":net["name"],
        "package_name":pkg["name"],
        "quantity":    req.quantity,
    }


@app.post("/api/order/stars/invoice")
async def create_stars_invoice(req: StarsInvoiceReq, user: dict = Depends(get_user)):
    pkg = db.get_package_by_id(req.package_id)
    net = db.get_network_by_id(req.network_id)

    if not pkg or not net:
        raise HTTPException(400, "شبكة أو باقة غير صالحة")

    stars_price = pkg["price"]  # استخدام price كعدد نجوم
    available   = db.count_available_cards(req.network_id, req.package_id)
    if available < req.quantity:
        raise HTTPException(400, f"المتوفر فقط {available} كرت")

    total_stars = int(stars_price) * req.quantity
    uid         = user.get("id")
    payload     = f"buycard|{req.network_id}|{req.package_id}|{req.quantity}"

    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/createInvoiceLink",
            json={
                "title":       f"كروت — {net['name']}",
                "description": f"{pkg['name']} × {req.quantity}",
                "payload":     payload,
                "currency":    "XTR",
                "prices":      [{"label": pkg["name"], "amount": total_stars}],
            },
        )
        data = resp.json()

    if not data.get("ok"):
        raise HTTPException(500, f"فشل إنشاء الفاتورة: {data.get('description')}")

    return {
        "invoice_link": data["result"],
        "total_stars":  total_stars,
        "network_name": net["name"],
        "package_name": pkg["name"],
        "quantity":     req.quantity,
    }


@app.get("/api/orders")
def get_my_orders(user: dict = Depends(get_user)):
    uid = user.get("id")
    with db.get_conn() as conn:
        rows = conn.execute("""
            SELECT o.id, o.quantity, o.total_price, o.payment_method,
                   o.status, o.created_at, o.completed_at,
                   n.name AS network_name,
                   p.name AS package_name
            FROM orders o
            JOIN networks n ON n.id = o.network_id
            JOIN packages p ON p.id = o.package_id
            WHERE o.buyer_id = ?
            ORDER BY o.id DESC LIMIT 20
        """, (uid,)).fetchall()
    return [dict(r) for r in rows]


# ═══════════════════════════════════════════════════════════════
#  👨‍💼  Admin Endpoints
# ═══════════════════════════════════════════════════════════════

@app.get("/api/admin/stats")
def admin_stats(user: dict = Depends(get_admin)):
    s = db.get_stats()
    return s


@app.get("/api/admin/inventory")
def admin_inventory(user: dict = Depends(get_admin)):
    with db.get_conn() as conn:
        rows = conn.execute("""
            SELECT n.id AS network_id, n.name AS net_name,
                   p.id AS package_id, p.name AS pkg_name, p.price,
                   COUNT(CASE WHEN c.status='available' THEN 1 END) AS available,
                   COUNT(CASE WHEN c.status='sold'      THEN 1 END) AS sold,
                   COUNT(*) AS total
            FROM networks n
            CROSS JOIN packages p
            LEFT JOIN cards c ON c.network_id=n.id AND c.package_id=p.id
            GROUP BY n.id, p.id
            HAVING total > 0
            ORDER BY n.id, p.id
        """).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/admin/orders/pending")
def admin_pending_orders(user: dict = Depends(get_admin)):
    orders = db.list_pending_bank_orders()
    result = []
    for o in orders:
        row = dict(o)
        row["buyer_display"] = get_buyer_display(o)
        result.append(row)
    return result


@app.post("/api/admin/orders/{order_id}/confirm")
async def admin_confirm_order(order_id: int, user: dict = Depends(get_admin)):
    order = db.get_order_by_id(order_id)
    if not order:
        raise HTTPException(404, "الطلب غير موجود")

    cards = db.complete_bank_order(order_id)
    if not cards:
        raise HTTPException(400, "المخزون ناقص أو الطلب محلول مسبقاً")

    msg = format_cards_message(order["network_name"], order["package_name"], cards)
    async with httpx.AsyncClient(timeout=15) as client:
        await client.post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            json={"chat_id": order["buyer_id"], "text": msg, "parse_mode": "HTML"},
        )

    return {"success": True, "cards_sent": len(cards)}


@app.post("/api/admin/orders/{order_id}/cancel")
async def admin_cancel_order(order_id: int, user: dict = Depends(get_admin)):
    order = db.get_order_by_id(order_id)
    if not order:
        raise HTTPException(404, "الطلب غير موجود")

    if not db.cancel_bank_order(order_id):
        raise HTTPException(400, "تعذّر إلغاء الطلب")

    async with httpx.AsyncClient(timeout=15) as client:
        await client.post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            json={
                "chat_id": order["buyer_id"],
                "text": f"❌ تم إلغاء طلبك رقم #{order_id}.\n📞 للاستفسار تواصل مع المشرف.",
            },
        )
    return {"success": True}


@app.get("/api/admin/networks")
def admin_get_networks(user: dict = Depends(get_admin)):
    return [dict(n) for n in db.list_networks()]


@app.post("/api/admin/networks")
def admin_add_network(req: AddNetworkReq, user: dict = Depends(get_admin)):
    # add_network in original bot only takes (name, identifier)
    with db.get_conn() as conn:
        import sqlite3
        try:
            conn.execute(
                "INSERT INTO networks (name, identifier, is_active) VALUES (?, ?, 1)",
                (req.name.strip(), req.identifier.strip()),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(400, "المعرّف مستخدم مسبقاً")
    return {"success": True}


@app.put("/api/admin/networks/{network_id}/toggle")
def admin_toggle_network(network_id: int, user: dict = Depends(get_admin)):
    db.toggle_network_status(network_id)
    return {"success": True}


@app.delete("/api/admin/networks/{network_id}")
def admin_delete_network(network_id: int, user: dict = Depends(get_admin)):
    ok, msg = db.delete_network(network_id)
    if not ok:
        raise HTTPException(400, msg)
    return {"success": True, "message": msg}


@app.get("/api/admin/packages")
def admin_get_packages(user: dict = Depends(get_admin)):
    return [dict(p) for p in db.list_packages()]


@app.post("/api/admin/packages")
def admin_add_package(req: AddPackageReq, user: dict = Depends(get_admin)):
    if not db.add_package(req.name, int(req.price)):
        raise HTTPException(400, "الباقة موجودة مسبقاً")
    return {"success": True}


@app.put("/api/admin/packages/{package_id}/toggle")
def admin_toggle_package(package_id: int, user: dict = Depends(get_admin)):
    db.toggle_package_status(package_id)
    return {"success": True}


@app.put("/api/admin/packages/{package_id}/price")
def admin_update_price(package_id: int, req: UpdatePriceReq, user: dict = Depends(get_admin)):
    if req.price is not None:
        db.update_package_price(package_id, int(req.price))
    return {"success": True}


@app.delete("/api/admin/packages/{package_id}")
def admin_delete_package(package_id: int, user: dict = Depends(get_admin)):
    ok, msg = db.delete_package(package_id)
    if not ok:
        raise HTTPException(400, msg)
    return {"success": True, "message": msg}


# ═══════════════════════════════════════════════════════════════
#  ▶️  تشغيل
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print(f"🚀 {BRAND_NAME} API → http://{API_HOST}:{API_PORT}")
    print(f"📖 Docs → http://localhost:{API_PORT}/docs")
    uvicorn.run(app, host=API_HOST, port=API_PORT, log_level="info")
