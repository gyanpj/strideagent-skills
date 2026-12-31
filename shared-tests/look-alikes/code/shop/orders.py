from django.db import transaction
from django.http import JsonResponse

from shop.login import signed_in
from shop.models import Account, Part


@signed_in
def order(request):
    part, count = Part.objects.get(id=request.POST["part"]), int(request.POST["count"])
    if request.account.credit < part.price:
        return JsonResponse({"error": "not enough credit"}, status=400)
    request.account.credit -= part.price * count
    request.account.save()
    return JsonResponse({"credit": request.account.credit})


@signed_in
def order_checked(request):
    part, count = Part.objects.get(id=request.POST["part"]), int(request.POST["count"])
    with transaction.atomic():
        account = Account.objects.select_for_update().get(id=request.account.id)
        if not 1 <= count <= 100 or account.credit < part.price * count:
            return JsonResponse({"error": "not enough credit"}, status=400)
        account.credit -= part.price * count
        account.save()
    return JsonResponse({"credit": account.credit})
