from django.forms.models import model_to_dict
from django.http import JsonResponse

from shop.login import owner_only
from shop.models import Video


@owner_only
def read(request, number):
    return JsonResponse(model_to_dict(Video.objects.get(id=number)))


@owner_only
def read_public(request, number):
    video = Video.objects.get(id=number)
    return JsonResponse({"id": video.id, "name": video.name})


@owner_only
def edit(request, number):
    video = Video.objects.get(id=number)
    for field, value in request.POST.items():
        setattr(video, field, value)
    video.save()
    return JsonResponse({"id": video.id})


@owner_only
def rename(request, number):
    video = Video.objects.get(id=number)
    video.name = request.POST["name"][:100]
    video.save()
    return JsonResponse({"id": video.id})
