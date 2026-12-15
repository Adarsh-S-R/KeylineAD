import React from "react";
import { Easing, Img, interpolate, spring, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import { Stage } from "../components/Stage";
import { FONT_MONO, FONT_SANS, THEME } from "../font";

export const Scene6Outro: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const ease = Easing.bezier(0.16, 1, 0.3, 1);

  const logoScale = spring({
    frame,
    fps,
    config: { damping: 20, stiffness: 120 },
  });

  const cmdOp = interpolate(frame, [20, 46], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const cmdY = interpolate(frame, [20, 50], [22, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: ease });

  const urlOp = interpolate(frame, [38, 66], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

  // Soft receding screenshot cards behind main CTA
  const bgScale = interpolate(frame, [0, 120], [1.06, 0.96], { extrapolateRight: "clamp", easing: ease });
  const bgOp = interpolate(frame, [0, 35], [0, 0.14], { extrapolateRight: "clamp" });

  return (
    <Stage accentShift={30}>
      {/* Subtle floating glass cards background */}
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          gap: 36,
          opacity: bgOp,
          transform: `scale(${bgScale}) rotate(-4deg)`,
          filter: "blur(5px)",
        }}
      >
        <Img src={staticFile("overview-dark.png")} style={{ width: 640, borderRadius: 16, border: `1px solid ${THEME.borderStrong}` }} />
        <Img src={staticFile("attack-graph-fullscreen.png")} style={{ width: 640, borderRadius: 16, border: `1px solid ${THEME.borderStrong}` }} />
      </div>

      {/* Main Centered Outro */}
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          gap: 28,
        }}
      >
        <Img
          src={staticFile("logo-compact-dark-transparent.png")}
          style={{
            width: 480,
            transform: `scale(${logoScale})`,
            filter: "drop-shadow(0 24px 60px rgba(0, 0, 0, 0.65))",
          }}
        />

        <div
          style={{
            opacity: cmdOp,
            transform: `translate3d(0, ${cmdY}px, 0)`,
            fontFamily: FONT_SANS,
            fontSize: 32,
            fontWeight: 600,
            color: THEME.textSecondary,
          }}
        >
          Launch anywhere in seconds. Zero external dependencies.
        </div>

        <div
          style={{
            opacity: cmdOp,
            transform: `translate3d(0, ${cmdY}px, 0)`,
            padding: "18px 34px",
            borderRadius: 14,
            background: "rgba(17, 20, 28, 0.94)",
            border: `1px solid ${THEME.borderStrong}`,
            boxShadow: "0 20px 60px rgba(0, 0, 0, 0.6)",
            fontFamily: FONT_MONO,
            fontSize: 24,
            fontWeight: 600,
            color: THEME.textPrimary,
            display: "flex",
            alignItems: "center",
            gap: 14,
          }}
        >
          <span style={{ color: THEME.sevLow }}>$</span>
          <span>kad ui --db keylinead.db --listen 127.0.0.1:8080</span>
        </div>

        <div
          style={{
            opacity: urlOp,
            fontFamily: FONT_MONO,
            fontSize: 18,
            fontWeight: 600,
            color: THEME.accent,
            marginTop: 8,
            letterSpacing: "0.02em",
          }}
        >
          github.com/Adarsh-S-R/KeylineAD · Open Source (Apache-2.0)
        </div>
      </div>
    </Stage>
  );
};
