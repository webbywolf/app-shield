// Fixed twin: the app asks the server; the server holds the admin key.
import { API_BASE } from "./config";

export async function fetchAdminReport(userJwt: string) {
  const res = await fetch(`${API_BASE}/admin/report`, { // near-miss:SEC004
    headers: { Authorization: `Bearer ${userJwt}` },
  });
  return res.json();
}
