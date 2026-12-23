// Fixed twin: the query text is a bound value, never part of the filter grammar.
import { requireUser } from "../../../server/auth";
import { db } from "../../../server/db";

export async function GET(request: Request) { // near-miss:API001
  await requireUser(request);
  const q = (new URL(request.url).searchParams.get("q") ?? "").slice(0, 64);
  const { data } = await db.from("products").select("id,name").ilike("name", `%${q}%`).limit(20); // near-miss:SQL002
  return Response.json(data);
}
