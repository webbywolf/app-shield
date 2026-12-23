// Demo fixture: the app decides who has paid.
import AsyncStorage from "@react-native-async-storage/async-storage";

export async function unlockAfterPurchase() {
  await AsyncStorage.setItem("is_premium", "true"); // plant:ENT001
}

export async function canUseFeature() {
  return (await AsyncStorage.getItem("is_premium")) === "true"; // plant:ENT001
}

export async function markPaid(db: any, userId: string) {
  await db.from("profiles").update({ is_premium: true }).eq("id", userId); // plant:ENT001
}
