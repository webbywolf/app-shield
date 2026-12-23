// Fixed twin: an origin allow-list, an admin check on the route, no headers in the log.
const express = require("express");
const cors = require("cors");
const https = require("https");
const { requireAdmin } = require("./auth");

const PAYMENTS_API_SECRET = process.env.PAYMENTS_API_SECRET; // near-miss:SEC002

const app = express();
app.use(cors({ origin: ["https://app.shield-demo.invalid"] })); // near-miss:COR001
app.use(express.json());

const upstream = new https.Agent({ rejectUnauthorized: true }); // near-miss:NET003

app.get("/health", (req, res) => res.json({ ok: true })); // near-miss:API001

app.post("/admin/refund", requireAdmin, async (req, res) => { // near-miss:API001
  console.log("refund request", { orderId: req.body.orderId }); // near-miss:LOG001
  res.json({ refunded: req.body.orderId, agent: Boolean(upstream), configured: Boolean(PAYMENTS_API_SECRET) });
});

app.listen(3000);
