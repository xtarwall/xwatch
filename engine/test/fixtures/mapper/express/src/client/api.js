import axios from "axios";
const api = axios.create({ baseURL: "/api" });
export const order = (items) => api.post("/orders", { items });
export const me = (id) => api.get("/me", { params: { id } });
