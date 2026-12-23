// Demo fixture: an admin key reaches the app bundle through app config.
import Constants from "expo-constants";

export function adminHeaders() {
  const adminKey = Constants.expoConfig?.extra?.serviceRoleKey; // plant:SEC004
  return { apikey: adminKey };
}
