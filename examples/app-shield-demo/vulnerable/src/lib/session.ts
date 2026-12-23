// Demo fixture: tokens kept in unencrypted storage and written to the log.
import AsyncStorage from "@react-native-async-storage/async-storage";
import { createClient } from "@supabase/supabase-js";

const PROJECT_URL = "https://project.shield-demo.invalid";
const BROWSER_KEY = process.env.EXPO_PUBLIC_DB_PUBLISHABLE_KEY ?? "";

export const db = createClient(PROJECT_URL, BROWSER_KEY, {
  auth: { storage: AsyncStorage, persistSession: true }, // plant:STO002
});

export async function saveSession(accessToken: string) {
  await AsyncStorage.setItem("auth.access_token", accessToken); // plant:STO001
  console.log("signed in", accessToken); // plant:LOG001
}
