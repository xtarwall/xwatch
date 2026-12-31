/** Rails: a sign-in filter in a concern that sends the caller to "/login" (real-apps, 1 Jan 2027), with unsafe twins. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const app = (body: string, filter = "before_action :require_logged_in_user") => {
  const r = mapFiles([
    { path: "Gemfile", text: 'gem "rails"\n' },
    { path: "config/routes.rb", text: 'Rails.application.routes.draw do\n  post "/wipe", to: "items#wipe"\nend\n' },
    { path: "app/controllers/concerns/gate.rb", text: `module Gate\n  def require_logged_in_user\n${body}\n  end\nend\n` },
    { path: "app/controllers/application_controller.rb", text: "class ApplicationController < ActionController::Base\n  include Gate\nend\n" },
    { path: "app/controllers/items_controller.rb", text: `class ItemsController < ApplicationController\n  ${filter}\n  def wipe\n    Item.delete_all\n  end\nend\n` },
  ]);
  return r.allRoutes[0]!.facts.guard;
};
const OK = '    if @user\n      true\n    else\n      redirect_to "/login"\n    end';

test("Rails: a named sign-in filter that sends the caller to the login page counts; one that does not is not judged", () => {
  assert.equal(app(OK), "session");
  assert.equal(app('    if @user\n      true\n    else\n      redirect_to "/about"\n    end'), "unknown");
  assert.equal(app("    @seen = true"), "unknown");
  assert.equal(app(OK, "before_action :require_logged_in_user, only: [:show]"), "none");
});
