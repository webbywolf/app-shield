// Demo fixture: open CORS, an admin route with no caller check, headers in the log.
const express = require("express");
const cors = require("cors");
const https = require("https");

const app = express();
app.use(cors()); // plant:COR001
app.use(express.json());

const upstream = new https.Agent({ rejectUnauthorized: false }); // plant:NET003

app.get("/health", (req, res) => res.json({ ok: true }));

app.post("/admin/refund", async (req, res) => { // plant:API001
  console.log("refund request", req.headers); // plant:LOG001
  res.json({ refunded: req.body.orderId, agent: Boolean(upstream) });
});

app.listen(3000);
