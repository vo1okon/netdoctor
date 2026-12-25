/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#09090B",
        sidebar: "#0D0D10",
        card: "#111114",
        hover: "#18181B",
        border: "#27272A",
        layer: {
          dpi: "#10B981",
          vpn: "#3B82F6",
          ai: "#A855F7",
          direct: "#71717A",
          error: "#EF4444",
        },
      },
      fontFamily: {
        sans: ['"Inter"', '"Segoe UI Variable"', '"Segoe UI"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', '"Cascadia Mono"', "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
