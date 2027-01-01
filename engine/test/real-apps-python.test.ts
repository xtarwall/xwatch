/**
 * Python sign-in that a route inherits (real-apps, 1 Jan 2027): from a class, a router class, or a class view's base;
 * and routes under a prefix held in a constant. Every guarded shape has an unsafe twin that must read "none".
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

type F = { path: string; text: string };
const map = (dep: string, files: Record<string, string>) => mapFiles([{ path: "requirements.txt", text: dep + "\n" }, { path: "app/db.py", text: "def get_db():\n    db = connect()\n    try:\n        yield db\n    finally:\n        db.close()\n" }, ...Object.entries(files).map(([path, text]): F => ({ path, text }))]);
const guards = (r: ReturnType<typeof map>) => Object.fromEntries(r.allRoutes.map((x) => [`${x.method} ${x.path}`, x.facts.guard]));

const BASE = `from fastapi import Depends, FastAPI, HTTPException, Request
from .db import get_db

def signed_in(request: Request):
    token = request.cookies.get("sid")
    if token is None or not verify_token(token):
        raise HTTPException(status_code=401)
    return token

def peek(request: Request):
    token = request.cookies.get("sid")
    if token is None:
        return None
    if len(token) > 90:
        raise HTTPException(status_code=401)
    return token

class Plain:
    db = Depends(get_db)

class Member(Plain):
    who = Depends(signed_in)

class Open(Member):
    who = Depends(get_db)
`;
const ITEMS = (parent: string, bind = "@view(router)") => `from fastapi import APIRouter
from .cbv import view
from .parts import ${parent}

router = APIRouter(prefix="/items")

${bind}
class Items(${parent}):
    @router.post("/wipe")
    def wipe(self, email: str):
        self.db.execute("delete from items")
        return {}
`;
const PARTS = "from .base import *\n";
const MAIN = "from fastapi import FastAPI\nfrom .items import router\napp = FastAPI()\napp.include_router(router)\n";
const cbv = (parent: string, bind?: string) => guards(map("fastapi", { "app/base.py": BASE, "app/parts.py": PARTS, "app/items.py": ITEMS(parent, bind), "app/main.py": MAIN }))["POST /items/wipe"];

test("FastAPI class view: sign-in set on a parent class counts; the same class without it, or with it replaced, is open", () => {
  assert.equal(cbv("Member"), "session");
  assert.equal(cbv("Plain"), "none");
  assert.equal(cbv("Open"), "none"); // the nearer class sets the same name to something harmless
});

test("FastAPI class view: a class not handed to its router, or a parent we cannot read, is not judged", () => {
  assert.equal(cbv("Member", "@frozen"), "unknown");
  const r = map("fastapi", { "app/items.py": ITEMS("Elsewhere").replace("from .parts", "from outside"), "app/main.py": MAIN });
  assert.equal(guards(r)["POST /items/wipe"], "unknown");
});

test("FastAPI: a dependency that can come back empty is never a sign-in check", () => {
  const app = (dep: string) => guards(map("fastapi", { "app/base.py": BASE, "app/main.py": `from fastapi import Depends, FastAPI\nfrom .base import ${dep}\napp = FastAPI()\n@app.post("/x")\ndef x(who=Depends(${dep})):\n    return {}\n` }))["POST /x"];
  assert.equal(app("signed_in"), "session");
  assert.equal(app("peek"), "unknown");
});

const ROUTERS = (inner: string) => `from fastapi import APIRouter, Depends
from .base import get_db, signed_in

class TeamRouter(APIRouter):
    def __init__(self, prefix: str = "", **kw):
        super().__init__(prefix=prefix, dependencies=[Depends(${inner})], **kw)
`;
const routerApp = (inner: string) => guards(map("fastapi", {
  "app/base.py": BASE, "app/routers.py": ROUTERS(inner),
  "app/main.py": "from fastapi import APIRouter, FastAPI\nfrom .routers import TeamRouter\nBASE = \"/v1\"\nitems = APIRouter(prefix=\"/items\")\n@items.delete(\"/{item_id}\")\ndef gone(item_id: int):\n    return {}\nteam = TeamRouter(prefix=\"/team\")\nteam.include_router(items)\napp = FastAPI()\napp.include_router(team, prefix=BASE)\n",
}));

test("FastAPI: a router class of the repo gives its routes the dependency its constructor sets, under a constant prefix", () => {
  assert.deepEqual(routerApp("signed_in"), { "DELETE /v1/team/items/:item_id": "session" });
  assert.deepEqual(routerApp("get_db"), { "DELETE /v1/team/items/:item_id": "none" });
});

const dj = (base: string, view = "") => guards(map("django", {
  "site/settings.py": 'ROOT_URLCONF = "site.urls"\n',
  "site/urls.py": 'from django.urls import include, path\nfrom shop import views\nprefix = ""\nif len(views.__name__) > 90:\n    prefix = "x/"\nitems = [path("wipe/", views.Wipe.as_view())]\nurlpatterns = [path(f"{prefix}shop/", include(items))]\n',
  "shop/bases.py": "from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin\nfrom django.views import View\n\nclass Member(LoginRequiredMixin, View):\n    pass\n\nclass Anyone(View):\n    page = 1\n\nclass Poster(Anyone):\n    def post(self, request):\n        return None\n",
  "shop/views.py": `from .bases import *\n\nclass Wipe(${base}):\n${view || "    def post(self, request):\n        return None\n"}`,
}));

test("Django class view: a sign-in mixin on a base class counts; a base without one is open; an inherited method is read", () => {
  assert.deepEqual(dj("Member"), { "POST /shop/wipe": "session" });
  assert.deepEqual(dj("Anyone"), { "POST /shop/wipe": "none" });
  assert.deepEqual(dj("Poster", "    size = 2\n"), { "POST /shop/wipe": "none" });
});

test("Django REST: the view's own AllowAny wins over a base that asks for sign-in", () => {
  const api = (own: string) => guards(map("django djangorestframework", {
    "site/settings.py": 'ROOT_URLCONF = "site.urls"\n',
    "site/urls.py": 'from django.urls import path\nfrom shop.views import Wipe\nurlpatterns = [path("wipe/", Wipe.as_view())]\n',
    "shop/bases.py": "from rest_framework.views import APIView\nfrom rest_framework.permissions import IsAuthenticated\nclass Base(APIView):\n    permission_classes = [IsAuthenticated]\n",
    "shop/views.py": `from rest_framework.permissions import AllowAny\nfrom .bases import Base\nclass Wipe(Base):\n${own}    def post(self, request):\n        return None\n`,
  }))["POST /wipe"];
  assert.equal(api(""), "session");
  assert.equal(api("    permission_classes = [AllowAny]\n"), "none");
});

test("Django: a page that turns away people who are signed in is not behind a sign-in check; the opposite one is", () => {
  const view = (cond: string) => guards(map("django", {
    "site/settings.py": 'ROOT_URLCONF = "site.urls"\n',
    "site/urls.py": 'from django.urls import path\nfrom shop import views\nurlpatterns = [path("join/", views.join)]\n',
    "shop/views.py": `from django.http import HttpResponseForbidden\ndef join(request):\n    if ${cond}:\n        return HttpResponseForbidden()\n    return make()\n`,
  }))["POST /join"];
  assert.equal(view("request.user.is_authenticated"), "unknown");
  assert.equal(view("closed or request.user.is_authenticated"), "unknown");
  assert.equal(view("not request.user.is_authenticated"), "session");
});
