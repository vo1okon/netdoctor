import { useId } from "react";

interface BrandMarkProps {
  variant?: "icon" | "mono";
  size?: number;
  className?: string;
  decorative?: boolean;
}

const OCTOPUS_BODY_PATH =
  "M256,34.36C364.31,34.36 455.72,131.44 442.49,240.6C439.73,263.33 431.26,285.1 417.52,303.44C412.57,310.03 396.93,322.83 394.49,328.26C393.73,329.96 394.64,331.57 395.68,332.91C424.44,369.96 450.75,322.32 472.78,330.16C478.62,332.23 483.17,337.18 485.08,343.05C493.82,369.86 453.12,398.99 431.47,405.12C410.08,411.16 386.72,408.36 366.65,399.14C361.58,396.82 347.72,385.49 342.78,390.96C337.02,397.32 346.87,412.13 350.96,417.16C360.43,428.82 376.27,429.31 385.64,439.79C403.95,460.26 376.5,476.18 358.41,477.41C328.65,479.44 300.26,463.56 282.39,440.43C277.39,433.96 261.09,401.09 256,401.09C250.91,401.09 234.61,433.96 229.61,440.43C211.74,463.56 183.35,479.44 153.59,477.41C135.5,476.18 108.05,460.26 126.36,439.79C135.73,429.31 151.57,428.82 161.04,417.16C165.13,412.13 174.98,397.32 169.22,390.96C164.28,385.49 150.42,396.82 145.35,399.14C125.28,408.36 101.92,411.16 80.53,405.12C58.88,398.99 18.18,369.86 26.92,343.05C28.83,337.18 33.38,332.23 39.22,330.16C61.25,322.32 87.56,369.96 116.32,332.91C117.36,331.57 118.27,329.96 117.51,328.26C115.07,322.83 99.43,310.03 94.48,303.44C80.74,285.1 72.27,263.33 69.51,240.6C56.28,131.44 147.69,34.36 256,34.36Z";

const OCTOPUS_MONO_PATH =
  `${OCTOPUS_BODY_PATH}M143.31,255.96a29,29 0 1,0 58,0a29,29 0 1,0 -58,0ZM310.69,255.96a29,29 0 1,0 58,0a29,29 0 1,0 -58,0Z`;

export function BrandMark({
  variant = "icon",
  size = 28,
  className = "",
  decorative = true,
}: BrandMarkProps) {
  const isMono = variant === "mono";
  const gradId = `tako-grad-${useId().replace(/:/g, "")}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 512 512"
      width={size}
      height={size}
      className={`block shrink-0 ${className}`}
      aria-hidden={decorative ? true : undefined}
      role={decorative ? undefined : "img"}
      aria-label={decorative ? undefined : "Tako"}
    >
      {isMono ? (
        <path d={OCTOPUS_MONO_PATH} fill="currentColor" fillRule="evenodd" />
      ) : (
        <>
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#3DF2AE" />
              <stop offset="100%" stopColor="#10B981" />
            </linearGradient>
          </defs>
          <path d={OCTOPUS_BODY_PATH} fill={`url(#${gradId})`} />
          <circle cx="172.31" cy="255.96" r="29" fill="#11161F" />
          <circle cx="339.69" cy="255.96" r="29" fill="#11161F" />
        </>
      )}
    </svg>
  );
}
