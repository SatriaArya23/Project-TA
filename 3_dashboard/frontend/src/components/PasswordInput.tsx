import React, { useState } from "react";
import { Icon } from "./Icons";

interface Props extends React.InputHTMLAttributes<HTMLInputElement> {
  leadingIcon?: "lock";
  eyeLabel?: string;
}

export const PasswordInput: React.FC<Props> = ({ leadingIcon, eyeLabel = "password", className, ...rest }) => {
  const [visible, setVisible] = useState(false);
  return (
    <div className="wz-field">
      {leadingIcon === "lock" && <Icon name="lock" className="wz-field-ikon" />}
      <input {...rest} type={visible ? "text" : "password"} className={className} />
      <button
        type="button"
        className={`wz-eye-btn${visible ? " terlihat" : ""}`}
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? `Hide ${eyeLabel}` : `Show ${eyeLabel}`}
        aria-pressed={visible}
        title={visible ? `Hide ${eyeLabel}` : `Show ${eyeLabel}`}
      >
        <Icon name={visible ? "eyeOff" : "eye"} />
      </button>
    </div>
  );
};
