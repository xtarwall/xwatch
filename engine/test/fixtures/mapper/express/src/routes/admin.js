import express from "express";
const adminRouter = express.Router();
adminRouter.get("/stats", (req, res) => res.json({ users: 1 })); // @route
export default adminRouter;
