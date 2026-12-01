import express from "express";
import Stripe from "stripe";
import { requireAuth, requireAdmin } from "../auth.js";
import { deleteInvoice } from "../controllers/invoices.js";
import Invoice from "../models/invoice.js";

const router = express.Router();
const stripe = new Stripe(process.env.STRIPE_KEY);

router.post("/charge", requireAuth, async (req, res) => { // @route
  const charge = await stripe.paymentIntents.create({ amount: req.body.amount, currency: "usd" });
  res.json(charge);
});

router.route("/invoices/:id")
  .get(requireAuth, getInvoice) // @route
  .delete(requireAdmin, deleteInvoice); // @route

async function getInvoice(req, res) {
  const inv = await Invoice.findById(req.params.id);
  res.json(inv);
}

export default router;
