/**
 * Path findings on handlers whose input cannot name a file (real-apps, 1 Jan 2027): each quiet shape has an unsafe twin
 * that differs in one thing and must still be found. All in memory; nothing is executed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const HEAD = `from enum import StrEnum
from uuid import UUID
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from .store import base_for, docs, render

app = FastAPI()

class Size(StrEnum):
    small = "small.webp"
    big = "big.webp"

class Shelf:
    big = "big.webp"
`;
const py = (body: string) => mapFiles([{ path: "requirements.txt", text: "fastapi\n" }, { path: "app/main.py", text: HEAD + body }])
  .localChecks.filter((c) => c.kind === "path_traversal").length;
const route = (sig: string, ...body: string[]) => `
@app.get("/f/{a}/{b}")
def show(${sig}):
${body.map((l) => "    " + l).join("\n")}
`;

test("Python: a UUID, a number or a listed value cannot name a file; the same handler with a string can", () => {
  const body = ['p = base_for("x") / f"{a}" / b', "return FileResponse(p)"];
  assert.equal(py(route("a: UUID, b: Size", ...body)), 0);
  assert.equal(py(route("a: int, b: Size = Size.small", ...body)), 0);
  assert.equal(py(route("a: UUID, b: str", ...body)), 1);
  assert.equal(py(route("a: UUID | str, b: Size", ...body)), 1);
  assert.equal(py(route("a: UUID, b: Shelf", ...body)), 1); // not an enum
  assert.equal(py(route("a: UUID, b: Unknown", ...body)), 1);
});

test("Python: resolve() then is_relative_to(base) then raise is quiet; every almost-guard is still found", () => {
  const sig = "a: UUID, b: str";
  const safe = ["base = base_for(\"x\")", "p = (base / b).resolve()", "if not p.is_relative_to(base.resolve()):", "    raise HTTPException(400)", "return FileResponse(p)"];
  assert.equal(py(route(sig, ...safe)), 0);
  const twin = (from: string, to: string) => py(route(sig, ...safe.map((l) => l.replace(from, to))));
  assert.equal(twin("    raise HTTPException(400)", "    print(\"outside\")"), 1);
  assert.equal(twin("(base / b).resolve()", "base / b"), 1);
  assert.equal(twin("return FileResponse(p)", "return FileResponse(base / b)"), 1);
  assert.equal(twin("p.is_relative_to(base.resolve()):", "p.is_relative_to(base.resolve()) and a:"), 1);
  assert.equal(py(route(sig, "base = base_for(b)", ...safe.slice(1))), 1); // the base itself comes from the input
  assert.equal(py(route(sig, ...safe.slice(0, 4), "p = base / b", "return FileResponse(p)")), 1);
  assert.equal(py(route(sig, safe[0], safe[1], "if a:", "    if not p.is_relative_to(base.resolve()):", "        raise HTTPException(400)", safe[4])), 1);
});

test("Python: the path a stored record holds is quiet; a path built from the input next to it is found", () => {
  assert.equal(py(route("a: str, b: str", "doc = docs.get_one(a)", "return FileResponse(doc.path)")), 0);
  assert.equal(py(route("a: str, b: str", "doc = docs.get_one(a)", "return FileResponse(base_for(a))")), 1);
  assert.equal(py(route("a: str, b: str", "doc = base_for(a)", "return FileResponse(doc)")), 1);
  assert.equal(py(route("a: str, b: str", "doc = docs.get_one(a).folder / b", "return FileResponse(doc)")), 1);
});

const cs = (sig: string, body: string) => mapFiles([
  { path: "App.csproj", text: '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' },
  { path: "FilesController.cs", text: `using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("files")]
public class FilesController : ControllerBase {
  [HttpGet("{id}")]
  public ActionResult Get(${sig}) {
    ${body}
  }
}
` },
]).localChecks.filter((c) => c.kind === "path_traversal").length;

test("C#: a Guid or a number cannot name a file; a string in the same place can", () => {
  const body = 'var item = _store.Find(id); var path = item.Path; return PhysicalFile(path, "image/png");';
  assert.equal(cs("[FromRoute, Required] Guid id", body), 0);
  assert.equal(cs("[FromRoute] int id", body), 0);
  assert.equal(cs("[FromRoute] string id", 'var path = _root + id; return PhysicalFile(path, "image/png");'), 1);
  assert.equal(cs("[FromRoute] Guid id, [FromQuery] string name", 'var path = _root + id + name; return PhysicalFile(path, "image/png");'), 1);
});
