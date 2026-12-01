import { PrismaClient } from "@prisma/client";
const prisma = new PrismaClient();

export default async function handler(req, res) { // @route
  switch (req.method) {
    case "GET": {
      const u = await prisma.user.findUnique({ where: { id: String(req.query.id) } });
      return res.json({ email: u?.email });
    }
    case "DELETE":
      await prisma.user.delete({ where: { id: String(req.query.id) } });
      return res.status(204).end();
  }
}
