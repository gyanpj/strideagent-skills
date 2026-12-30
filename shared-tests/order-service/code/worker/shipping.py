"""Book a shipment with the carrier for each order event."""
import os

from framework import http, queue

CARRIER_KEY = os.environ["CARRIER_API_KEY"]
channel = queue.connect("queue://events:5672")


@channel.on("orders")
def handle(event):
    # Anyone who can reach the queue can send this event. Nothing checks the sender.
    http.post("https://carrier.example.invalid/shipments", verify=False,
              headers={"X-Api-Key": CARRIER_KEY},
              json={"order": event["order_id"], "address": event.get("address")})
