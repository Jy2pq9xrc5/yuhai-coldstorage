from pathlib import Path
from django.urls import path, include

urlpatterns = [
    path('', include('cold_storage.urls')),
]
