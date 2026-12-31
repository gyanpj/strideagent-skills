from django.db import models


class Account(models.Model):
    email = models.CharField(max_length=200)
    unlock_code = models.CharField(max_length=20, default="")
    blocked = models.BooleanField(default=False)
    credit = models.IntegerField(default=100)


class Video(models.Model):
    name = models.CharField(max_length=100)
    # Options for the converter, which staff set. They become part of a command.
    converter_options = models.CharField(max_length=200, default="-c:v h264")


class Part(models.Model):
    price = models.IntegerField()
