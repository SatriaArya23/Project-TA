import React from "react";

export const BrandMark: React.FC<{
  size?: "sm" | "md" | "lg";
  animated?: boolean;
}> = ({ size = "sm", animated = true }) => {
  const cls = `fg-mark fg-mark-${size}${animated ? " fg-mark-anim" : ""}`;
  return (
    <span className={cls} aria-hidden="true">
      <svg className="fg-mark-svg" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
        {/* Subtle expanding radar pulse ring */}
        <circle className="fg-pulse-ring" cx="24" cy="24" r="20" />
        {/* Hexagonal cybersecurity shield */}
        <path
          className="fg-shield-fill"
          d="M24 4.5L39.5 10.8V24.2C39.5 32.8 32.9 39.8 24 43.5C15.1 39.8 8.5 32.8 8.5 24.2V10.8L24 4.5Z"
        />
        <path
          className="fg-shield-stroke"
          d="M24 4.5L39.5 10.8V24.2C39.5 32.8 32.9 39.8 24 43.5C15.1 39.8 8.5 32.8 8.5 24.2V10.8L24 4.5Z"
        />
        {/* Inner structural facet */}
        <path
          className="fg-shield-inner"
          d="M24 8.5L35.8 13.3V24C35.8 30.6 30.8 36 24 39.1C17.2 36 12.2 30.6 12.2 24V13.3L24 8.5Z"
        />
        {/* Real-time network flow waveform */}
        <path
          className="fg-wave-track"
          d="M13.5 25.5H18L21.3 16.5L26 31.5L29.6 22H34.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <path
          className="fg-wave-signal"
          d="M13.5 25.5H18L21.3 16.5L26 31.5L29.6 22H34.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        {/* Telemetry nodes */}
        <circle className="fg-node fg-node-start" cx="13.5" cy="25.5" r="2.1" />
        <circle className="fg-node fg-node-peak" cx="21.3" cy="16.5" r="2.2" />
        <circle className="fg-node fg-node-end" cx="34.5" cy="22" r="2.3" />
      </svg>
    </span>
  );
};
