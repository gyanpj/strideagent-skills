"""Tools that let an AI agent of a customer read and change orders."""
import os

from framework import http, tool

SERVICE_TOKEN = os.environ["AGENT_SERVICE_TOKEN"]  # one token for all customers, role support


@tool("read_orders", "List the orders of a customer")
def read_orders(customer_id):
    return http.get("http://orders:8080/support/orders/" + customer_id,
                    headers={"Authorization": "Bearer " + SERVICE_TOKEN})


@tool("change_address", "Change the delivery address of an order")
def change_address(order_id, address):
    return http.patch("http://orders:8080/orders/" + order_id,
                      headers={"Authorization": "Bearer " + SERVICE_TOKEN},
                      json={"address": address})
