// Fixed twin: caller checked, entitlement read on the server, bound parameters.
import { requireUser } from "../../../server/auth";
import { pool } from "../../../server/db";
import { getEntitlement } from "../../../server/entitlements";

const ALLOWED_ORIGINS = ["https://app.shield-demo.invalid"];
const ORDERS_TABLE = "orders";

export async function POST(request: Request) { // near-miss:API001
  const user = await requireUser(request);
  const entitlement = await getEntitlement(user.id);
  const limit = entitlement.isPremium ? 1000 : 10; // near-miss:ENT002
  const rows = await pool.query(
    "SELECT id, total FROM orders WHERE owner_id = $1 LIMIT $2", // near-miss:SQL001
    [user.id, limit],
  );
  const count = await pool.query(`SELECT count(*) FROM ${ORDERS_TABLE} WHERE owner_id = $1`, [user.id]); // near-miss:SQL001
  const origin = request.headers.get("origin") ?? "";
  const cors = ALLOWED_ORIGINS.includes(origin)
    ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } // near-miss:COR001
    : {};
  return new Response(JSON.stringify({ rows: rows.rows, count: count.rows[0] }), { headers: cors });
}
