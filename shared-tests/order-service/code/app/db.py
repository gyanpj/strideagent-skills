"""The one database connection of the order service."""
import os

from framework import sql

database = sql.connect(
    host="orders-db", user="orders_app", password=os.environ["DB_PASSWORD"], tls=False)
