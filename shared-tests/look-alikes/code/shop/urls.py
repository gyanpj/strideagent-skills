from django.contrib import admin
from django.urls import path

from shop import health, orders, search, unlock, video

urlpatterns = [
    path("admin/", admin.site.urls),
    path("unlock", unlock.unlock),
    path("unlock/v2", unlock.unlock_checked),
    path("videos/<int:number>", video.read),
    path("videos/<int:number>/public", video.read_public),
    path("videos/<int:number>/edit", video.edit),
    path("videos/<int:number>/rename", video.rename),
    path("customers", search.find),
    path("customers/exact", search.find_exact),
    path("orders", orders.order),
    path("orders/checked", orders.order_checked),
    path("health", health.health),
]
