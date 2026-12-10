import React from "react";

export type IconName =
  | "menu"
  | "x"
  | "bulan"
  | "matahari"
  | "keluar"
  | "pengaturan"
  | "overview"
  | "anomali"
  | "model"
  | "review"
  | "ai"
  | "blokir"
  | "rekaman"
  | "audit"
  | "panah"
  | "user"
  | "lock"
  | "eye"
  | "eyeOff"
  | "camera"
  | "trash"
  | "rotate"
  | "flip"
  | "reset"
  | "send"
  | "plus"
  | "copy"
  | "check";

export const Icon: React.FC<{ name: IconName; className?: string }> = ({ name, className = "ikon" }) => {
  return (
    <svg className={className} viewBox="0 0 24 24" aria-hidden="true">
      {name === "menu" && <path d="M4 7h16M4 12h16M4 17h16" />}
      {name === "x" && <path d="M6 6l12 12M18 6 6 18" />}
      {name === "bulan" && <path d="M19.5 14.5A8 8 0 0 1 9.5 4.5a8 8 0 1 0 10 10z" />}
      {name === "matahari" && (
        <>
          <circle cx="12" cy="12" r="4" />
          <path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4" />
        </>
      )}
      {name === "keluar" && <path d="M14 4.5h4.5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1H14M10 8l-4 4 4 4M6 12h10" />}
      {name === "pengaturan" && (
        <>
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
        </>
      )}
      {name === "overview" && (
        <>
          <rect x="3.5" y="3.5" width="7" height="7" rx="1.2" />
          <rect x="13.5" y="3.5" width="7" height="7" rx="1.2" />
          <rect x="3.5" y="13.5" width="7" height="7" rx="1.2" />
          <rect x="13.5" y="13.5" width="7" height="7" rx="1.2" />
        </>
      )}
      {name === "anomali" && (
        <>
          <path d="M12 3.5 21 19.5H3L12 3.5z" />
          <path d="M12 9.5v4.5M12 16.8v.4" />
        </>
      )}
      {name === "model" && (
        <>
          <path d="M12 3 4 7.5 12 12l8-4.5L12 3z" />
          <path d="M4 12l8 4.5 8-4.5M4 16.5 12 21l8-4.5" />
        </>
      )}
      {name === "review" && (
        <>
          <path d="M9 11.5 11.2 13.7 15.5 9.2" />
          <rect x="4" y="4" width="16" height="16" rx="2" />
        </>
      )}
      {name === "ai" && <path d="M12 3.5 14 9l5.5 2-5.5 2-2 5.5-2-5.5L4.5 11 10 9l2-5.5z" />}
      {name === "blokir" && (
        <>
          <circle cx="12" cy="12" r="8.5" />
          <path d="M6.2 6.2 17.8 17.8" />
        </>
      )}
      {name === "rekaman" && <path d="M3.5 12h4l2.2-6 4.6 12 2.2-6h4" />}
      {name === "audit" && (
        <>
          <path d="M6 4h12a1.5 1.5 0 0 1 1.5 1.5v13A1.5 1.5 0 0 1 18 20H6a1.5 1.5 0 0 1-1.5-1.5v-13A1.5 1.5 0 0 1 6 4z" />
          <path d="M8.5 9h7M8.5 13h7M8.5 17h4.5" />
        </>
      )}
      {name === "panah" && <path d="M14 5h5v5M10 14 19 5M19 13v6a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h6" />}
      {name === "user" && (
        <>
          <circle cx="12" cy="8.5" r="3.8" />
          <path d="M4.5 20c.8-3.8 3.8-5.8 7.5-5.8s6.7 2 7.5 5.8" />
        </>
      )}
      {name === "lock" && (
        <>
          <rect x="5" y="11" width="14" height="9.5" rx="1.8" />
          <path d="M8 11V7.8a4 4 0 0 1 8 0V11" />
        </>
      )}
      {name === "eye" && (
        <>
          <path d="M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z" />
          <circle cx="12" cy="12" r="3" />
        </>
      )}
      {name === "eyeOff" && (
        <>
          <path d="M3 3l18 18" />
          <path d="M10.6 10.6a2.8 2.8 0 0 0 3.8 3.8" />
          <path d="M9.9 5.2A10.7 10.7 0 0 1 12 5.5c6.2 0 10 6.5 10 6.5a18.2 18.2 0 0 1-3.3 4.1" />
          <path d="M6.3 6.3A18.3 18.3 0 0 0 2 12s3.8 6.5 10 6.5c1.5 0 2.9-.3 4.2-.8" />
        </>
      )}
      {name === "camera" && (
        <>
          <path d="M4 8.5A1.5 1.5 0 0 1 5.5 7h2.2l1.4-2h5.8l1.4 2h2.2A1.5 1.5 0 0 1 20 8.5v9A1.5 1.5 0 0 1 18.5 19h-13A1.5 1.5 0 0 1 4 17.5v-9z" />
          <circle cx="12" cy="13" r="3.2" />
        </>
      )}
      {name === "trash" && (
        <>
          <path d="M4.5 7h15M9.5 7V5a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v2M6.5 7l.8 12a1.5 1.5 0 0 0 1.5 1.4h6.4a1.5 1.5 0 0 0 1.5-1.4L17.5 7" />
          <path d="M10 11v5.5M14 11v5.5" />
        </>
      )}
      {name === "rotate" && (
        <>
          <path d="M20 12a8 8 0 1 1-2.3-5.6L20 8.5" />
          <path d="M20 4v4.5h-4.5" />
        </>
      )}
      {name === "flip" && (
        <>
          <path d="M12 3v18" />
          <path d="M8.5 7 3.5 17h5V7z" />
          <path d="M15.5 7 20.5 17h-5V7z" />
        </>
      )}
      {name === "reset" && (
        <>
          <path d="M4 12a8 8 0 1 0 2.3-5.6L4 8.5" />
          <path d="M4 4v4.5h4.5" />
        </>
      )}
      {name === "send" && (
        <>
          <path d="M12 19V5" />
          <path d="M6.5 10.5 12 5l5.5 5.5" />
        </>
      )}
      {name === "plus" && <path d="M12 5v14M5 12h14" />}
      {name === "copy" && (
        <>
          <rect x="9" y="9" width="11" height="11" rx="2" />
          <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
        </>
      )}
      {name === "check" && <path d="M5 12.5 9.5 17 19 7.5" />}
    </svg>
  );
};
