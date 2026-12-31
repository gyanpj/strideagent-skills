from django.http import HttpResponseForbidden

from shop.models import Account
from shop.tokens import account_of


def signed_in(view):
    def checked(request, *args, **options):
        request.account = account_of(request.headers.get("Authorization", ""))
        return view(request, *args, **options) if request.account else HttpResponseForbidden()
    return checked


def staff_only(view):
    def checked(request, *args, **options):
        return view(request, *args, **options) if request.account.is_staff else (
            HttpResponseForbidden())
    return signed_in(checked)


def owner_only(view):
    def checked(request, number, **options):
        owned = Account.objects.filter(id=request.account.id, video=number).exists()
        return view(request, number, **options) if owned else HttpResponseForbidden()
    return signed_in(checked)
