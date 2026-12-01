import jwt from "jsonwebtoken";
export function requireAuth(req, res, next) { req.user = jwt.verify(req.headers.authorization, process.env.JWT); next(); }
export function requireAdmin(req, res, next) { if (req.user?.role !== "admin") return res.status(403).end(); next(); }
