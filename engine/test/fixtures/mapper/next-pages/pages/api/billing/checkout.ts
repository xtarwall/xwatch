import Stripe from "stripe";
import { getServerSession } from "next-auth";
const stripe = new Stripe(process.env.STRIPE_KEY);

export default async function handler(req, res) { // @route
  if (req.method !== "POST") return res.status(405).end();
  const session = await getServerSession(req, res, {});
  if (!session) return res.status(401).end();
  const s = await stripe.checkout.sessions.create({ mode: "payment", line_items: req.body.items });
  res.json({ url: s.url });
}
