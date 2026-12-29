/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "var(--bg-canvas)",
        sidebar: "var(--bg-sidebar)",
        surface: "var(--bg-surface)",
        "table-head": "var(--bg-table-head)",
        elevated: "var(--bg-elevated)",
        hover: "var(--bg-hover)",
        subtle: "var(--border-subtle)",
        strong: "var(--border-strong)",
        primary: "var(--text-primary)",
        secondary: "var(--text-secondary)",
        muted: "var(--text-muted)",
        bg: "var(--bg-canvas)",
        card: "var(--bg-surface)",
        border: "var(--border-subtle)",
        layer: {
          dpi: "#10B981",
          vpn: "#3B82F6",
          ai: "#A855F7",
          direct: "#71717A",
          error: "#EF4444",
        },
      },
      fontFamily: {
        sans: ['"Segoe UI Variable Text"', '"Inter"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', '"Cascadia Mono"', "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
