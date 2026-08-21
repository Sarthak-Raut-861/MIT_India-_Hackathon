import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        ink: "#05070b",
        panel: "#0b1118",
        teal: {
          DEFAULT: "#00f5d4",
          dim: "#0b3d38",
          glow: "#00f5d466",
        },
        crimson: {
          DEFAULT: "#ff2d55",
          dim: "#4a1220",
        },
        amber: "#ffb020",
        gold: "#e4c16f",
        ice: "#e7eef8",
        mute: "#7b8ba0",
      },
      fontFamily: {
        sans: ["var(--font-geist-sans)", "system-ui", "sans-serif"],
        mono: ["var(--font-geist-mono)", "ui-monospace", "monospace"],
      },
      boxShadow: {
        teal: "0 0 24px #00f5d422, inset 0 0 0 1px #00f5d422",
        crimson: "0 0 28px #ff2d5533",
      },
    },
  },
  plugins: [],
};
export default config;
