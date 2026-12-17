import React from "react";

export const BrandMark: React.FC<{
  size?: "sm" | "md" | "lg";
  animated?: boolean;
}> = ({ size = "sm", animated = false }) => {
  const cls = `asuna-mark asuna-mark-${size}${animated ? " asuna-mark-anim" : ""}`;
  return (
    <span className={cls} aria-hidden="true">
      <img className="asuna-mark-img asuna-mark-light" src="/asuna-logo-light.png" alt="" />
      <img className="asuna-mark-img asuna-mark-dark" src="/asuna-logo-dark.png" alt="" />
    </span>
  );
};
