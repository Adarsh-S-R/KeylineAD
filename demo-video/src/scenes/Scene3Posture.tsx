import React from "react";
import { Easing, Img, interpolate, staticFile, useCurrentFrame } from "remotion";
import { BrowserBezel, CalloutPill, Stage } from "../components/Stage";
import { THEME } from "../font";

export const Scene3Posture: React.FC = () => {
  const frame = useCurrentFrame();
  const ease = Easing.bezier(0.22, 1, 0.36, 1);

  // Camera motion: wide -> zoom onto Posture Summary Ring & Severity Bars -> pan right -> reveal Light theme
  const camScale = interpolate(frame, [0, 55, 145, 225, 264], [1.0, 1.38, 1.38, 1.08, 1.04], {
    extrapolateRight: "clamp",
    easing: ease,
  });
  const camX = interpolate(frame, [0, 55, 145, 225, 264], [0, 62, -130, 0, 0], {
    extrapolateRight: "clamp",
    easing: ease,
  });
  const camY = interpolate(frame, [0, 55, 145, 225, 264], [0, 155, 145, 10, 0], {
    extrapolateRight: "clamp",
    easing: ease,
  });

  const frameOp = interpolate(frame, [0, 20], [0, 1], { extrapolateRight: "clamp" });
  const lightReveal = interpolate(frame, [152, 205], [100, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: ease });

  return (
    <Stage accentShift={12}>
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          opacity: frameOp,
        }}
      >
        <BrowserBezel url="http://127.0.0.1:8080 · Overview">
          <div
            style={{
              width: "100%",
              height: "100%",
              position: "relative",
              transformOrigin: "center center",
              transform: `translate3d(${camX}px, ${camY}px, 0) scale(${camScale})`,
            }}
          >
            <Img src={staticFile("overview-dark.png")} style={{ width: "100%", height: "100%", objectFit: "cover" }} />
            <div
              style={{
                position: "absolute",
                inset: 0,
                clipPath: `inset(0 0 0 ${lightReveal}%)`,
              }}
            >
              <Img src={staticFile("overview-light.png")} style={{ width: "100%", height: "100%", objectFit: "cover" }} />
            </div>
            {/* Crisp divider sweep line */}
            {lightReveal > 0.5 && lightReveal < 99.5 && (
              <div
                style={{
                  position: "absolute",
                  top: 0,
                  bottom: 0,
                  left: `${lightReveal}%`,
                  width: 3,
                  background: THEME.accent,
                  boxShadow: `0 0 24px ${THEME.accent}`,
                }}
              />
            )}
          </div>
        </BrowserBezel>
      </div>

      <CalloutPill
        eyebrow="Posture Dashboard"
        title="Weighted Score Ring, Coverage & Dual Ink Themes"
        delayFrames={16}
        align="left"
        bottom={46}
      />
    </Stage>
  );
};
