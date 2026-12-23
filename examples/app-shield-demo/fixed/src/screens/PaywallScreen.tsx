// Fixed twin: the server says who has paid. Local storage holds UI state only.
import AsyncStorage from "@react-native-async-storage/async-storage";

export async function canUseFeature(api: { get: (path: string) => Promise<{ active: boolean }> }) {
  const res = await api.get("/entitlements/me"); // near-miss:ENT001
  return res.active === true;
}

export async function rememberOnboarding() {
  await AsyncStorage.setItem("onboarding.done", "1"); // near-miss:ENT001
}
