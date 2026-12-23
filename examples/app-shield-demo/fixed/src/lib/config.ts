// Fixed twin. The app holds public values only. Secrets stay on the server.
export const API_BASE = "https://api.shield-demo.invalid/v1"; // near-miss:NET001
export const DEV_API_BASE = "http://localhost:8081/v1"; // near-miss:NET001
export const billingApiKey = "appl_fixture0000demo0000"; // near-miss:SEC002 public SDK key prefix
export const dbKey = process.env.EXPO_PUBLIC_DB_PUBLISHABLE_KEY; // near-miss:SEC003
