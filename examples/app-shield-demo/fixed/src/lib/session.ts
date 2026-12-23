// Fixed twin: the session goes to the platform keystore; the log shows no token.
import AsyncStorage from "@react-native-async-storage/async-storage";
import { createClient } from "@supabase/supabase-js";
import * as SecureStore from "expo-secure-store";

const PROJECT_URL = "https://project.shield-demo.invalid";
const BROWSER_KEY = process.env.EXPO_PUBLIC_DB_PUBLISHABLE_KEY ?? "";

const secureAdapter = {
  getItem: (k: string) => SecureStore.getItemAsync(k),
  setItem: (k: string, v: string) => SecureStore.setItemAsync(k, v),
  removeItem: (k: string) => SecureStore.deleteItemAsync(k),
};

export const db = createClient(PROJECT_URL, BROWSER_KEY, {
  auth: { storage: secureAdapter, persistSession: true }, // near-miss:STO002
});

export async function saveSession(accessToken: string) {
  await SecureStore.setItemAsync("auth.access_token", accessToken); // near-miss:STO001
  await AsyncStorage.setItem("ui.theme", "dark"); // near-miss:STO001
  console.log("signed in", { hasToken: Boolean(accessToken) }); // near-miss:LOG001
}
