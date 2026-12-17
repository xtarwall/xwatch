from flask import Blueprint, abort
from flask_login import current_user, login_required

admin_bp = Blueprint("admin", __name__)


@admin_bp.before_request
@login_required
def only_admins():
    if not current_user.is_admin:
        abort(403)


@admin_bp.post("/users/<int:uid>/ban")  # @route  safe: the blueprint checks the admin role before every route
def ban(uid):
    return {"banned": uid}
