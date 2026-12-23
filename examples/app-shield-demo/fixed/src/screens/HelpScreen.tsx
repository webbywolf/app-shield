// Fixed twin: one allowed origin, no file access, navigation checked.
import React from "react";
import { WebView } from "react-native-webview";

const HELP_URL = "https://help.shield-demo.invalid/";

export function HelpScreen() {
  return (
    <WebView
      source={{ uri: HELP_URL }}
      originWhitelist={["https://help.shield-demo.invalid"]} // near-miss:WEB001
      allowFileAccess={false} // near-miss:WEB001
      mixedContentMode="never" // near-miss:WEB001
      onShouldStartLoadWithRequest={(req) => req.url.startsWith(HELP_URL)}
    />
  );
}
