// Demo fixture: a filter string built from the query text.
import { db } from "../../../server/db";

export async function GET(request: Request) { // plant:API001
  const q = new URL(request.url).searchParams.get("q") ?? "";
  const { data } = await db.from("products").select("id,name").or(`name.ilike.%${q}%,sku.eq.${q}`); // plant:SQL002
  return Response.json(data);
}
