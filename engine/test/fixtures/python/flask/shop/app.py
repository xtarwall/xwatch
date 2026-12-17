import anthropic
import stripe
from flask import Flask, jsonify, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import current_user, login_required
from .admin import admin_bp
from .models import Order, Profile, db

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app)
app.register_blueprint(admin_bp, url_prefix="/admin")
client = anthropic.Anthropic()


@app.route("/")  # @route  safe: nothing sensitive
def index():
    return "ok"


@app.route("/api/ask", methods=["POST"])  # @route  weak: model calls with no sign-in
def ask():
    q = request.get_json()["q"]
    msg = client.messages.create(model="claude-fixture", max_tokens=200, messages=[{"role": "user", "content": q}])
    return jsonify(text=msg.content[0].text)


@app.route("/api/ask-member", methods=["POST"])  # @route  safe twin: signed in and rate limited
@login_required
@limiter.limit("10/minute")
def ask_member():
    q = request.get_json()["q"]
    msg = client.messages.create(model="claude-fixture", max_tokens=200, messages=[{"role": "user", "content": q}])
    return jsonify(text=msg.content[0].text)


@app.route("/api/orders/<int:order_id>/refund", methods=["POST"])  # @route  weak: any signed-in user refunds any order
@login_required
def refund(order_id):
    order = Order.query.get_or_404(order_id)
    stripe.Refund.create(payment_intent=order.payment_intent)
    db.session.commit()
    return jsonify(ok=True)


@app.route("/api/orders/<int:order_id>/cancel", methods=["POST"])  # @route  safe twin: owner-scoped, idempotent
@login_required
@limiter.limit("5/minute")
def cancel(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    stripe.Refund.create(payment_intent=order.payment_intent, idempotency_key=f"cancel-{order.id}")
    return jsonify(ok=True)


@app.get("/api/profiles/<int:pid>")  # @route  weak: personal data with no sign-in
def profile(pid):
    p = Profile.query.get_or_404(pid)
    return jsonify(email=p.email, phone=p.phone)


@app.get("/api/me")  # @route  safe twin: own profile, signed in
@login_required
def me():
    return jsonify(email=current_user.email)


METHODS = ["GET"]


@app.route("/api/dyn", methods=METHODS)  # @route  methods built at run time
def dyn():
    return "x"


app.add_url_rule("/legacy", view_func=index)  # @route  registered in a way the pack does not follow
