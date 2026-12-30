"""HTTP routes of the order service."""
from app import events
from app.auth import current_user, require_role
from app.db import database
from framework import Refused, route


@route("GET", "/orders/{order_id}")
def get_order(request, order_id):
    claims = current_user(request)
    order = database.one("SELECT * FROM orders WHERE id = ?", (order_id,))
    if not order or order["customer_id"] != claims["sub"]:
        raise Refused(404)
    return order


@route("PATCH", "/orders/{order_id}")
def change_address(request, order_id):
    claims = current_user(request)
    database.run("UPDATE orders SET address = ? WHERE id = ?",
                 (request.json["address"], order_id))
    events.publish("order-changed", order_id=order_id, address=request.json["address"],
                   changed_by=claims["sub"])
    return {"ok": True}


@route("GET", "/orders")
def search_orders(request):
    claims = current_user(request)
    text = request.query.get("q", "")
    return database.all(
        "SELECT * FROM orders WHERE customer_id = '" + claims["sub"] + "' AND item LIKE '%"
        + text + "%'")


@route("GET", "/support/orders/{customer_id}")
def support_orders(request, customer_id):
    claims = current_user(request)
    require_role(claims, "support")
    return database.all("SELECT * FROM orders WHERE customer_id = ?", (customer_id,))
