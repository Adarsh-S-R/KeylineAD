import React from "react";
import { Easing, interpolate, useCurrentFrame } from "remotion";
import { Stage } from "../components/Stage";
import { FONT_MONO, FONT_SANS, THEME } from "../font";

const CMD = "kad scan -d corp.local -s dc01.corp.local -u svc_audit --db keylinead.db";

const LOG_LINES: { start: number; prefix: string; color: string; text: string }[] = [
  { start: 68, prefix: "[*]", color: THEME.accent, text: "Connecting LDAPS/SMB -> dc01.corp.local (NTLM / Kerberos / PtH)" },
  { start: 90, prefix: "[+]", color: THEME.sevLow, text: "Parsed 1,428 AD objects & nTSecurityDescriptor ACEs" },
  { start: 112, prefix: "[+]", color: THEME.sevLow, text: "Audited SYSVOL GPOs, Registry.pol & ADCS templates (ESC1-ESC17)" },
  { start: 134, prefix: "[!]", color: THEME.tier0, text: "Posture 34/100 (Grade F) · 45 findings · 7 shortest paths to Tier-0" },
  { start: 156, prefix: "[+]", color: THEME.accent, text: "Saved snapshot to keylinead.db · serving UI on http://127.0.0.1:8080" },
];

export const Scene2CLI: React.FC = () => {
  const frame = useCurrentFrame();
  const ease = Easing.bezier(0.16, 1, 0.3, 1);

  const cardOp = interpolate(frame, [0, 24], [0, 1], { extrapolateRight: "clamp" });
  const rotY = interpolate(frame, [0, 75], [-9, 0], { extrapolateRight: "clamp", easing: ease });
  const rotX = interpolate(frame, [0, 75], [6, 0], { extrapolateRight: "clamp", easing: ease });
  const cardScale = interpolate(frame, [0, 75, 240], [0.94, 1.0, 1.025], { extrapolateRight: "clamp", easing: ease });

  const typedChars = Math.min(CMD.length, Math.max(0, Math.floor((frame - 14) * 1.45)));
  const cursorVisible = Math.floor(frame / 16) % 2 === 0;

  return (
    <Stage accentShift={6}>
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          padding: "70px 110px",
          gap: 34,
        }}
      >
        <div
          style={{
            opacity: interpolate(frame, [4, 30], [0, 1], { extrapolateRight: "clamp" }),
            transform: `translate3d(0, ${interpolate(frame, [4, 34], [18, 0], { extrapolateRight: "clamp", easing: ease })}px, 0)`,
            textAlign: "center",
          }}
        >
          <div style={{ fontFamily: FONT_MONO, fontSize: 15, fontWeight: 700, color: THEME.accent, letterSpacing: "0.1em", textTransform: "uppercase", marginBottom: 8 }}>
            Jumpbox-Native Collection
          </div>
          <div style={{ fontFamily: FONT_SANS, fontSize: 52, fontWeight: 800, letterSpacing: "-0.03em" }}>
            One Binary. Complete Domain Telemetry.
          </div>
        </div>

        {/* 3D Perspective Terminal Window */}
        <div
          style={{
            width: 1460,
            opacity: cardOp,
            transform: `perspective(1400px) rotateX(${rotX}deg) rotateY(${rotY}deg) scale(${cardScale})`,
            borderRadius: 18,
            border: `1px solid ${THEME.borderStrong}`,
            background: "#0c0f17",
            boxShadow: "0 40px 100px rgba(0, 0, 0, 0.72)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              height: 46,
              background: "#121622",
              borderBottom: `1px solid ${THEME.border}`,
              padding: "0 20px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
            }}
          >
            <div style={{ display: "flex", gap: 9 }}>
              <div style={{ width: 12, height: 12, borderRadius: "50%", background: "#ef5f57" }} />
              <div style={{ width: 12, height: 12, borderRadius: "50%", background: "#f5b83d" }} />
              <div style={{ width: 12, height: 12, borderRadius: "50%", background: "#3fc76b" }} />
            </div>
            <div style={{ fontFamily: FONT_MONO, fontSize: 13.5, color: THEME.textMuted }}>
              operator@pivot-box:~/engagements/corp
            </div>
            <div style={{ width: 52 }} />
          </div>

          <div style={{ padding: "36px 40px", fontFamily: FONT_MONO, fontSize: 22, lineHeight: 1.72, minHeight: 420 }}>
            <div style={{ color: THEME.textPrimary, marginBottom: 18 }}>
              <span style={{ color: THEME.sevLow, fontWeight: 700 }}>$ </span>
              <span>{CMD.slice(0, typedChars)}</span>
              {typedChars < CMD.length && (
                <span style={{ display: "inline-block", width: 11, height: 24, background: THEME.accent, verticalAlign: "text-bottom", marginLeft: 3, opacity: cursorVisible ? 1 : 0 }} />
              )}
            </div>

            {LOG_LINES.map((line) => {
              const lf = Math.max(0, frame - line.start);
              if (lf <= 0) return null;
              const lOp = interpolate(lf, [0, 14], [0, 1], { extrapolateRight: "clamp" });
              const lX = interpolate(lf, [0, 16], [-12, 0], { extrapolateRight: "clamp", easing: ease });
              return (
                <div key={line.text} style={{ opacity: lOp, transform: `translate3d(${lX}px, 0, 0)`, color: THEME.textSecondary }}>
                  <span style={{ color: line.color, fontWeight: 700, marginRight: 10 }}>{line.prefix}</span>
                  <span>{line.text}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </Stage>
  );
};
