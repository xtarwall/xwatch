import stripe
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.views.generic import ListView
from .forms import ProfileForm
from .models import Order, Payment, Report

SECRET = "whsec_fixture_only"


@require_POST
def pay(request, pk):
    """Weak: takes money with no sign-in and no double-submit guard."""
    order = Order.objects.get(pk=pk)
    stripe.PaymentIntent.create(amount=order.total, currency="usd")
    return JsonResponse({"ok": True})


class OrderDetail(LoginRequiredMixin, View):
    def get(self, request, pk):
        order = get_object_or_404(Order, pk=pk, user=request.user)
        return JsonResponse({"total": order.total})


class AccountView(LoginRequiredMixin, View):
    def get(self, request):
        return JsonResponse({"email": request.user.email})

    def post(self, request):
        form = ProfileForm(request.POST, instance=request.user.profile)
        if form.is_valid():
            form.save()
        return JsonResponse({"ok": True})


@csrf_exempt
@require_POST
def stripe_webhook(request):
    event = stripe.Webhook.construct_event(request.body, request.META["HTTP_STRIPE_SIGNATURE"], SECRET)
    Payment.objects.get_or_create(event_id=event["id"])
    return JsonResponse({"ok": True})


class ReportList(LoginRequiredMixin, ListView):
    model = Report


def legacy_detail(request, pk):
    return JsonResponse({"pk": pk})
