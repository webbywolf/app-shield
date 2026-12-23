// Demo fixture: a WebView that trusts every origin.
import React from "react";
import { WebView } from "react-native-webview";

export function HelpScreen({ url }: { url: string }) {
  return (
    <WebView
      source={{ uri: url }}
      originWhitelist={["*"]} // plant:WEB001
      allowUniversalAccessFromFileURLs // plant:WEB001
      mixedContentMode="always" // plant:WEB001
    />
  );
}
