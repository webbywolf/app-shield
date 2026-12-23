// Demo fixture: no caller check, a client flag decides the limit, SQL by interpolation.
import { pool } from "../../../server/db";

export async function POST(request: Request) { // plant:API001
  const body = await request.json();
  const limit = body.isPremium ? 1000 : 10; // plant:ENT002
  const rows = await pool.query(
    `SELECT id, total FROM orders WHERE owner_id = '${body.userId}' LIMIT ${limit}`, // plant:SQL001
  );
  return new Response(JSON.stringify(rows.rows), {
    headers: { "Access-Control-Allow-Origin": "*" }, // plant:COR001
  });
}
