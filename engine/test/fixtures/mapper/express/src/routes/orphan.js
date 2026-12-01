import express from "express";
const router = express.Router();
router.get("/lost", (req, res) => res.send("never mounted")); // @route
export default router;
