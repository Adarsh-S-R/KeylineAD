import "./font";
import React from "react";
import { Composition, Folder } from "remotion";
import { KeylineDemo } from "./KeylineDemo";
import { Scene1Intro } from "./scenes/Scene1Intro";
import { Scene2CLI } from "./scenes/Scene2CLI";
import { Scene3Posture } from "./scenes/Scene3Posture";
import { Scene4Findings } from "./scenes/Scene4Findings";
import { Scene5AttackGraph } from "./scenes/Scene5AttackGraph";
import { Scene6Outro } from "./scenes/Scene6Outro";

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Composition
        id="KeylineDemo"
        component={KeylineDemo}
        durationInFrames={1446}
        fps={60}
        width={1920}
        height={1080}
      />
      <Folder name="Scenes">
        <Composition id="Scene1Intro" component={Scene1Intro} durationInFrames={216} fps={60} width={1920} height={1080} />
        <Composition id="Scene2CLI" component={Scene2CLI} durationInFrames={240} fps={60} width={1920} height={1080} />
        <Composition id="Scene3Posture" component={Scene3Posture} durationInFrames={264} fps={60} width={1920} height={1080} />
        <Composition id="Scene4Findings" component={Scene4Findings} durationInFrames={264} fps={60} width={1920} height={1080} />
        <Composition id="Scene5AttackGraph" component={Scene5AttackGraph} durationInFrames={348} fps={60} width={1920} height={1080} />
        <Composition id="Scene6Outro" component={Scene6Outro} durationInFrames={204} fps={60} width={1920} height={1080} />
      </Folder>
    </>
  );
};
