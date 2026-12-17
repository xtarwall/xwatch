from django.contrib import admin
from django.urls import include, path, re_path
from rest_framework.routers import DefaultRouter
from shop import views
from shop.api import CustomerViewSet, InvoiceViewSet, ProfileViewSet

router = DefaultRouter()
router.register(r"invoices", InvoiceViewSet)  # @route  weak: detail actions read/change any invoice
router.register(r"customers", CustomerViewSet, basename="customer")  # @route  weak: customer records open to anyone
router.register(r"profiles", ProfileViewSet, basename="profile")  # @route  safe twin: scoped to the signed-in user

urlpatterns = [
    path("admin/", admin.site.urls),  # @route  the framework's own admin site
    path("api/", include(router.urls)),
    path("shop/", include("shop.urls")),
    re_path(r"^legacy/(?P<pk>[0-9]+)/$", views.legacy_detail),  # @route  answers every method: not assessed
]
