import React from "react";
import { Easing, Img, interpolate, staticFile, useCurrentFrame } from "remotion";
import { BrowserBezel, CalloutPill, Stage } from "../components/Stage";

export const Scene4Findings: React.FC = () => {
  const frame = useCurrentFrame();
  const ease = Easing.bezier(0.22, 1, 0.36, 1);

  // Camera motion: wide findings table -> zoom into rows & pagination -> glide right onto Verification Inspector
  const camScale = interpolate(frame, [0, 48, 130, 215, 264], [1.0, 1.38, 1.46, 1.52, 1.12], {
    extrapolateRight: "clamp",
    easing: ease,
  });
  const camX = interpolate(frame, [0, 48, 130, 215, 264], [0, 140, -290, -340, -40], {
    extrapolateRight: "clamp",
    easing: ease,
  });
  const camY = interpolate(frame, [0, 48, 130, 215, 264], [0, -110, 40, -40, 0], {
    extrapolateRight: "clamp",
    easing: ease,
  });

  return (
    <Stage accentShift={18}>
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <BrowserBezel url="http://127.0.0.1:8080 · Findings & Verification">
          <div
            style={{
              width: "100%",
              height: "100%",
              transformOrigin: "center center",
              transform: `translate3d(${camX}px, ${camY}px, 0) scale(${camScale})`,
            }}
          >
            <Img src={staticFile("findings.png")} style={{ width: "100%", height: "100%", objectFit: "cover" }} />
          </div>
        </BrowserBezel>
      </div>

      <CalloutPill
        eyebrow="134-Check Catalog & Overrides"
        title="Paginated Findings, Pentest PoC & Remediation Drawer"
        delayFrames={16}
        align="left"
        bottom={46}
      />
    </Stage>
  );
};
