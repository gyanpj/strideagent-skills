"""Publish order events to the queue."""
from framework import queue

channel = queue.connect("queue://events:5672")


def publish(kind, **fields):
    channel.send("orders", {"kind": kind, **fields})
