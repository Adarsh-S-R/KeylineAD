import { loadFont } from "@remotion/fonts";
import { continueRender, delayRender, staticFile } from "remotion";

export const FONT_SANS = "'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif";
export const FONT_MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

export const THEME = {
  bgDeep: "#07080d",
  bgPage: "#0b0d14",
  bgCard: "#11141c",
  bgRaised: "#1a1e28",
  border: "rgba(238, 240, 245, 0.1)",
  borderStrong: "rgba(238, 240, 245, 0.18)",
  textPrimary: "#eef0f5",
  textSecondary: "#a3a9b8",
  textMuted: "#7a8296",
  accent: "#189ce0",
  accentSoft: "rgba(24, 156, 224, 0.16)",
  tier0: "#f59e0b",
  tier0Soft: "rgba(245, 158, 11, 0.16)",
  sevCrit: "#e5484d",
  sevLow: "#4cc38a",
};

const handle = delayRender("Load Plus Jakarta Sans");
loadFont({
  family: "Plus Jakarta Sans",
  url: staticFile("PlusJakartaSans-Variable.woff2"),
  weight: "200 800",
})
  .then(() => continueRender(handle))
  .catch(() => continueRender(handle));
