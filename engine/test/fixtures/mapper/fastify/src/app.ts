import Fastify from "fastify";
import users from "./routes/users";

const fastify = Fastify();
fastify.register(users, { prefix: "/users" });

fastify.get("/ping", async () => "pong"); // @route
fastify.route({ // @route
  method: "POST",
  url: "/orders",
  preHandler: [fastify.authenticate],
  handler: async (req) => ({ ok: true, total: req.body }),
});
fastify.route({ method: ["GET", "HEAD"], url: "/multi", handler: async () => "x" }); // @route

fastify.listen({ port: 3000 });
