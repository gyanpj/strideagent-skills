from django.db import connection
from django.http import JsonResponse

from shop.login import staff_only


@staff_only
def find(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM account WHERE email LIKE %s", [request.GET["email"]])
        return JsonResponse({"found": cursor.fetchall()})


@staff_only
def find_exact(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM account WHERE email = %s", [request.GET["email"]])
        return JsonResponse({"found": cursor.fetchall()})
