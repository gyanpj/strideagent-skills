"""An account is blocked after too many wrong passwords. No code is stored until one is sent."""
import hmac

from django.http import JsonResponse

from shop.models import Account


def unlock(request):
    account = Account.objects.get(email=request.POST["email"])
    if request.POST.get("code", "") == account.unlock_code:
        account.blocked = False
        account.save()
        return JsonResponse({"token": account.new_token()})
    return JsonResponse({"error": "wrong code"}, status=403)


def unlock_checked(request):
    account = Account.objects.get(email=request.POST["email"])
    code = request.POST.get("code", "")
    if account.unlock_code and account.code_is_fresh() and hmac.compare_digest(
            code, account.unlock_code) and account.count_attempt():
        account.unlock_code = ""
        account.blocked = False
        account.save()
        return JsonResponse({"token": account.new_token()})
    return JsonResponse({"error": "wrong code"}, status=403)
