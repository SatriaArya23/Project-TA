import React from "react";

export const BrandMark: React.FC<{
  size?: "sm" | "md" | "lg";
  mode?: "idle" | "loader" | "static";
}> = ({ size = "sm", mode = "idle" }) => {
  const cls = `asuna-mark asuna-mark-${size} asuna-mark-${mode}`;
  return <span className={cls} aria-hidden="true" />;
};
