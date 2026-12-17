from django.urls import path
from . import views

urlpatterns = [
    path("orders/<int:pk>/pay/", views.pay),  # @route  weak
    path("orders/<int:pk>/", views.OrderDetail.as_view()),  # @route  safe
    path("account/", views.AccountView.as_view()),  # @route  safe (GET and POST)
    path("webhooks/stripe/", views.stripe_webhook),  # @route  safe
    path("reports/", views.ReportList.as_view()),  # @route  generic view
]
