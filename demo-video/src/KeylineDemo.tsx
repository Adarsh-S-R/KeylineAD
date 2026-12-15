import React from "react";
import { TransitionSeries, linearTiming, springTiming } from "@remotion/transitions";
import { fade } from "@remotion/transitions/fade";
import { slide } from "@remotion/transitions/slide";
import { Scene1Intro } from "./scenes/Scene1Intro";
import { Scene2CLI } from "./scenes/Scene2CLI";
import { Scene3Posture } from "./scenes/Scene3Posture";
import { Scene4Findings } from "./scenes/Scene4Findings";
import { Scene5AttackGraph } from "./scenes/Scene5AttackGraph";
import { Scene6Outro } from "./scenes/Scene6Outro";

export const KeylineDemo: React.FC = () => {
  return (
    <TransitionSeries>
      <TransitionSeries.Sequence durationInFrames={216} name="1-Intro">
        <Scene1Intro />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: 18 })}
      />
      <TransitionSeries.Sequence durationInFrames={240} name="2-CLI">
        <Scene2CLI />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition
        presentation={slide({ direction: "from-right" })}
        timing={springTiming({ config: { damping: 200 }, durationInFrames: 18 })}
      />
      <TransitionSeries.Sequence durationInFrames={264} name="3-Posture">
        <Scene3Posture />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: 18 })}
      />
      <TransitionSeries.Sequence durationInFrames={264} name="4-Findings">
        <Scene4Findings />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition
        presentation={slide({ direction: "from-right" })}
        timing={springTiming({ config: { damping: 200 }, durationInFrames: 18 })}
      />
      <TransitionSeries.Sequence durationInFrames={348} name="5-AttackGraph">
        <Scene5AttackGraph />
      </TransitionSeries.Sequence>
      <TransitionSeries.Transition
        presentation={fade()}
        timing={linearTiming({ durationInFrames: 18 })}
      />
      <TransitionSeries.Sequence durationInFrames={204} name="6-Outro">
        <Scene6Outro />
      </TransitionSeries.Sequence>
    </TransitionSeries>
  );
};
