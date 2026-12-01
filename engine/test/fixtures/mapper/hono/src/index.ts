import { Hono } from "hono";
import ai from "./ai";

const app = new Hono();

app.get("/", (c) => c.text("hi")); // @route
app.post("/upload", async (c) => { // @route
  const body = await c.req.parseBody();
  return c.json({ size: (body.file as File).size });
})
  .get("/status", (c) => c.json({ up: true })); // @route

app.route("/ai", ai);

export default app;
