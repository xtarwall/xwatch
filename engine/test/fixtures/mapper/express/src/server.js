import express from "express";
import rateLimit from "express-rate-limit";
import multer from "multer";
import billingRouter from "./routes/billing.js";
import adminRouter from "./routes/admin.js";
import accountRouter from "./routes/account.js";
import { requireAdmin } from "./auth.js";

const app = express();
const upload = multer({ dest: "tmp/" });
const version = "v1";
app.use(express.json());
app.use(rateLimit({ windowMs: 60000, max: 100 }));
app.use("/api/billing", billingRouter);
app.use("/admin", requireAdmin, adminRouter);
app.use("/account", accountRouter);

app.get("/health", (req, res) => res.send("ok")); // @route
app.post(`/api/${version}/things`, (req, res) => res.json(req.body)); // @route
app.all("/anything", (req, res) => res.end()); // @route
app.post("/api/upload", upload.single("file"), async (req, res) => { // @route
  res.json({ name: req.file.originalname });
});
const server = app.listen(3000);
server.on("error", (e) => console.error(e));
