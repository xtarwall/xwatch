import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_KEY!);
// export async function DELETE() {} <- a comment, not a route

export async function POST(req: Request) { // @route
  const sig = req.headers.get("stripe-signature")!;
  const event = stripe.webhooks.constructEvent(await req.text(), sig, process.env.WH!);
  if (event.type === "checkout.session.completed") { /* grant credits */ }
  return new Response("ok");
}
