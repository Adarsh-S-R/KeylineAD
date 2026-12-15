import React from "react";
import { Easing, Img, interpolate, staticFile, useCurrentFrame } from "remotion";
import { BrowserBezel, CalloutPill, Stage } from "../components/Stage";
import { THEME } from "../font";

export const Scene5AttackGraph: React.FC = () => {
  const frame = useCurrentFrame();
  const ease = Easing.bezier(0.22, 1, 0.36, 1);

  // Beat A (0-100): Full-screen overview -> zoom top Cypher & Prebuilt Queries toolbar
  // Beat B (100-210): Pan/zoom onto canvas path (Owned User/Group -> ESC6 -> CA Crown)
  // Beat C (210-348): Pan right onto Abuse | Linux | Windows | OPSEC | Fix Drawer
  const camScale = interpolate(frame, [0, 45, 105, 195, 290, 348], [1.0, 1.44, 1.58, 1.52, 1.42, 1.08], {
    extrapolateRight: "clamp",
    easing: ease,
  });
  const camX = interpolate(frame, [0, 45, 105, 195, 290, 348], [0, 95, 250, -350, -350, -30], {
    extrapolateRight: "clamp",
    easing: ease,
  });
  const camY = interpolate(frame, [0, 45, 105, 195, 290, 348], [0, 265, -20, -45, -75, 0], {
    extrapolateRight: "clamp",
    easing: ease,
  });

  // Clean sequential fade-out then fade-in for the two callout pills (never overlap)
  const firstCalloutOp = interpolate(frame, [172, 188], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const secondCalloutOp = interpolate(frame, [192, 212], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

  // Soft target highlight pulse over the graph node when camera locks in Beat B
  const pulseOp = interpolate(frame, [105, 125, 185, 210], [0, 0.9, 0.9, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const pulseScale = interpolate(frame, [105, 185], [0.85, 1.45], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: ease,
  });

  return (
    <Stage accentShift={24}>
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <BrowserBezel url="http://127.0.0.1:8080 · BloodHound Attack Graph (Full Screen)">
          <div
            style={{
              width: "100%",
              height: "100%",
              position: "relative",
              transformOrigin: "center center",
              transform: `translate3d(${camX}px, ${camY}px, 0) scale(${camScale})`,
            }}
          >
            <Img
              src={staticFile("attack-graph-fullscreen.png")}
              style={{ width: "100%", height: "100%", objectFit: "cover" }}
            />
            {pulseOp > 0 && (
              <div
                style={{
                  position: "absolute",
                  left: "37%",
                  top: "49%",
                  width: 84,
                  height: 84,
                  marginLeft: -42,
                  marginTop: -42,
                  borderRadius: "50%",
                  border: `2.5px solid ${THEME.tier0}`,
                  boxShadow: `0 0 28px ${THEME.tier0}`,
                  opacity: pulseOp,
                  transform: `scale(${pulseScale})`,
                  pointerEvents: "none",
                }}
              />
            )}
          </div>
        </BrowserBezel>
      </div>

      <div style={{ opacity: firstCalloutOp }}>
        <CalloutPill
          eyebrow="Full-Screen BloodHound Explore"
          title="14 Prebuilt Cypher Queries, Owned Target Halos & Path Solver"
          delayFrames={12}
          align="left"
          bottom={46}
        />
      </div>
      <div style={{ opacity: secondCalloutOp }}>
        <CalloutPill
          eyebrow="Edge Exploitation Drawer"
          title="Copy-Ready Linux (Certipy / bloodyAD / nxc) & Windows Commands"
          delayFrames={0}
          align="left"
          bottom={46}
        />
      </div>
    </Stage>
  );
};
