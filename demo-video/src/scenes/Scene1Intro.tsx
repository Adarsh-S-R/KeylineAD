import React from "react";
import { Easing, Img, interpolate, spring, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import { Stage } from "../components/Stage";
import { FONT_MONO, FONT_SANS, THEME } from "../font";

export const Scene1Intro: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const ease = Easing.bezier(0.16, 1, 0.3, 1);

  const logoScale = spring({
    frame,
    fps,
    config: { damping: 18, stiffness: 130 },
  });

  const ringOpacity = interpolate(frame, [10, 42, 95], [0, 0.6, 0.18], { extrapolateRight: "clamp" });
  const ringScale = interpolate(frame, [0, 80], [0.8, 1.32], { extrapolateRight: "clamp", easing: ease });

  const titleOp = interpolate(frame, [16, 44], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const titleY = interpolate(frame, [16, 48], [32, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: ease });

  const subOp = interpolate(frame, [30, 60], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const subY = interpolate(frame, [30, 62], [24, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: ease });

  const pills = [
    "Single Go Binary (kad)",
    "134 AD Security Rules",
    "Built-In Attack Graph & Cypher",
    "Zero Neo4j or CDN",
  ];

  return (
    <Stage accentShift={0}>
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          padding: "0 120px",
          gap: 28,
        }}
      >
        {/* Emblem + glow pulse */}
        <div style={{ position: "relative", width: 170, height: 170, display: "flex", alignItems: "center", justifyContent: "center" }}>
          <div
            style={{
              position: "absolute",
              inset: -24,
              borderRadius: "50%",
              background: "radial-gradient(circle, rgba(24, 156, 224, 0.38), transparent 68%)",
              opacity: ringOpacity,
              transform: `scale(${ringScale})`,
            }}
          />
          <Img
            src={staticFile("emblem-hex-dark.svg")}
            style={{
              width: 152,
              height: 152,
              transform: `scale(${logoScale})`,
              filter: "drop-shadow(0 18px 40px rgba(0, 0, 0, 0.55))",
            }}
          />
        </div>

        {/* Brand Wordmark */}
        <div
          style={{
            opacity: titleOp,
            transform: `translate3d(0, ${titleY}px, 0)`,
            fontFamily: FONT_SANS,
            fontSize: 96,
            fontWeight: 800,
            letterSpacing: "-0.04em",
            lineHeight: 1.0,
            display: "flex",
            alignItems: "baseline",
          }}
        >
          <span style={{ color: THEME.textPrimary }}>Keyline</span>
          <span style={{ color: THEME.accent }}>AD</span>
        </div>

        {/* Tagline */}
        <div
          style={{
            opacity: subOp,
            transform: `translate3d(0, ${subY}px, 0)`,
            fontFamily: FONT_SANS,
            fontSize: 34,
            fontWeight: 500,
            color: THEME.textSecondary,
            letterSpacing: "-0.015em",
            textAlign: "center",
            maxWidth: 980,
          }}
        >
          Active Directory Security Posture Auditor &amp; Attack Graph Workbench
        </div>

        {/* Staggered capability badges */}
        <div style={{ display: "flex", gap: 14, flexWrap: "wrap", justifyContent: "center", marginTop: 12 }}>
          {pills.map((label, i) => {
            const pf = Math.max(0, frame - (48 + i * 9));
            const pOp = interpolate(pf, [0, 22], [0, 1], { extrapolateRight: "clamp" });
            const pY = interpolate(pf, [0, 26], [18, 0], { extrapolateRight: "clamp", easing: ease });
            return (
              <div
                key={label}
                style={{
                  opacity: pOp,
                  transform: `translate3d(0, ${pY}px, 0)`,
                  padding: "11px 20px",
                  borderRadius: 999,
                  background: "rgba(17, 20, 28, 0.9)",
                  border: `1px solid ${THEME.borderStrong}`,
                  fontFamily: FONT_MONO,
                  fontSize: 15,
                  fontWeight: 600,
                  color: i === 2 ? THEME.tier0 : THEME.textPrimary,
                }}
              >
                {label}
              </div>
            );
          })}
        </div>
      </div>
    </Stage>
  );
};
