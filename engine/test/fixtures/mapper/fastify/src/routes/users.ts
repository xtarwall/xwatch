import { pool } from "../db";

export default async function users(fastify) {
  fastify.get("/:id", { preHandler: [fastify.authenticate], schema: { params: {} } }, async (req) => { // @route
    const r = await pool.query("select email from users where id = $1 and owner_id = $2", [req.params.id, req.user.id]);
    return r.rows[0];
  });
  fastify.delete("/:id", async (req) => { // @route
    await pool.query("delete from users where id = $1", [req.params.id]);
    return { ok: true };
  });
}
