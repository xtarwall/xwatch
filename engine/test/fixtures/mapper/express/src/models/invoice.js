import mongoose from "mongoose";
export default mongoose.model("Invoice", new mongoose.Schema({ total: Number }));
