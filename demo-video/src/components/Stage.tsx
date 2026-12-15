import React from "react";
import { AbsoluteFill, Easing, interpolate, useCurrentFrame, useVideoConfig } from "remotion";
import { FONT_MONO, FONT_SANS, THEME } from "../font";

export const Stage: React.FC<{
  children: React.ReactNode;
  accentShift?: number;
}> = ({ children, accentShift = 0 }) => {
  const frame = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();

  const orbX = interpolate(frame, [0, durationInFrames], [18 + accentShift, 32 + accentShift]);
  const orb2X = interpolate(frame, [0, durationInFrames], [82 - accentShift, 70 - accentShift]);
  const gridShift = interpolate(frame, [0, durationInFrames], [0, 36]);

  return (
    <AbsoluteFill
      style={{
        backgroundColor: THEME.bgDeep,
        fontFamily: FONT_SANS,
        color: THEME.textPrimary,
        overflow: "hidden",
      }}
    >
      {/* Subtle architectural dot matrix */}
      <div
        style={{
          position: "absolute",
          inset: -48,
          backgroundImage: "radial-gradient(rgba(238, 240, 245, 0.065) 1px, transparent 1px)",
          backgroundSize: "32px 32px",
          transform: `translate3d(${gridShift * 0.4}px, ${gridShift * 0.25}px, 0)`,
        }}
      />
      {/* Keyline Blue glow */}
      <div
        style={{
          position: "absolute",
          inset: 0,
          background: `radial-gradient(960px 620px at ${orbX}% 14%, rgba(24, 156, 224, 0.14), transparent 68%)`,
        }}
      />
      {/* Tier-0 Amber glow */}
      <div
        style={{
          position: "absolute",
          inset: 0,
          background: `radial-gradient(840px 560px at ${orb2X}% 88%, rgba(245, 158, 11, 0.085), transparent 65%)`,
        }}
      />
      {children}
    </AbsoluteFill>
  );
};

export const CalloutPill: React.FC<{
  eyebrow: string;
  title: string;
  delayFrames?: number;
  align?: "left" | "right" | "center";
  top?: number;
  bottom?: number;
}> = ({ eyebrow, title, delayFrames = 14, align = "left", top, bottom = 52 }) => {
  const frame = useCurrentFrame();
  const f = Math.max(0, frame - delayFrames);
  const ease = Easing.bezier(0.16, 1, 0.3, 1);

  const opacity = interpolate(f, [0, 26], [0, 1], { extrapolateRight: "clamp", easing: ease });
  const ty = interpolate(f, [0, 28], [22, 0], { extrapolateRight: "clamp", easing: ease });

  const posStyle: React.CSSProperties =
    align === "center"
      ? { left: "50%", transform: `translate3d(-50%, ${ty}px, 0)`, textAlign: "center" }
      : align === "right"
        ? { right: 72, transform: `translate3d(0, ${ty}px, 0)` }
        : { left: 72, transform: `translate3d(0, ${ty}px, 0)` };

  return (
    <div
      style={{
        position: "absolute",
        ...(top !== undefined ? { top } : { bottom }),
        ...posStyle,
        opacity,
        background: "rgba(17, 20, 28, 0.88)",
        border: `1px solid ${THEME.borderStrong}`,
        boxShadow: "0 24px 60px rgba(0, 0, 0, 0.55)",
        borderRadius: 16,
        padding: "16px 24px",
        display: "flex",
        flexDirection: "column",
        gap: 4,
        backdropFilter: "blur(14px)",
        zIndex: 20,
      }}
    >
      <span
        style={{
          fontFamily: FONT_MONO,
          fontSize: 13,
          fontWeight: 700,
          letterSpacing: "0.08em",
          textTransform: "uppercase",
          color: THEME.accent,
        }}
      >
        {eyebrow}
      </span>
      <span
        style={{
          fontFamily: FONT_SANS,
          fontSize: 22,
          fontWeight: 700,
          letterSpacing: "-0.015em",
          color: THEME.textPrimary,
        }}
      >
        {title}
      </span>
    </div>
  );
};

export const BrowserBezel: React.FC<{
  url: string;
  children: React.ReactNode;
  style?: React.CSSProperties;
}> = ({ url, children, style }) => {
  return (
    <div
      style={{
        width: 1580,
        height: 920,
        borderRadius: 20,
        border: `1px solid ${THEME.borderStrong}`,
        background: THEME.bgCard,
        boxShadow: "0 45px 120px rgba(0, 0, 0, 0.72), 0 0 0 1px rgba(255,255,255,0.03)",
        overflow: "hidden",
        display: "flex",
        flexDirection: "column",
        ...style,
      }}
    >
      <div
        style={{
          height: 44,
          background: "#0d1018",
          borderBottom: `1px solid ${THEME.border}`,
          padding: "0 18px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <div style={{ width: 11, height: 11, borderRadius: "50%", background: "#ef5f57" }} />
          <div style={{ width: 11, height: 11, borderRadius: "50%", background: "#f5b83d" }} />
          <div style={{ width: 11, height: 11, borderRadius: "50%", background: "#3fc76b" }} />
        </div>
        <div
          style={{
            fontFamily: FONT_MONO,
            fontSize: 12.5,
            color: THEME.textSecondary,
            background: THEME.bgRaised,
            border: `1px solid ${THEME.border}`,
            borderRadius: 7,
            padding: "4px 28px",
          }}
        >
          {url}
        </div>
        <div style={{ width: 52 }} />
      </div>
      <div style={{ position: "relative", flex: 1, overflow: "hidden", background: THEME.bgDeep }}>
        {children}
      </div>
    </div>
  );
};
