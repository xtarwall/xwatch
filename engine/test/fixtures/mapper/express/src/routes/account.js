import express from "express";
import { requireAuth } from "../auth.js";
const router = express.Router();
router.use(requireAuth);
router.get("/profile", (req, res) => res.json({ email: req.user.email })); // @route
export default router;
