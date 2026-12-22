import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          DEFAULT: "#122033",
          900: "#0b1524",
          800: "#122033",
          700: "#1c2d45",
          600: "#33465f",
          500: "#51637a",
        },
        paper: {
          DEFAULT: "#f5f2ea",
          50: "#fbf9f4",
          100: "#f5f2ea",
          200: "#e8e3d8",
          300: "#d5cfc0",
        },
        teal: {
          50: "#e8f3f1",
          100: "#cfe6e2",
          500: "#14746f",
          600: "#0f5d5a",
          700: "#0b4844",
          800: "#083634",
        },
        amber: {
          50: "#fbf1df",
          100: "#f6dfb8",
          500: "#b76e1b",
          600: "#965713",
          700: "#76430f",
        },
        signal: {
          red: "#a62b2b",
          green: "#1f6b45",
        },
      },
      fontFamily: {
        sans: [
          "Inter",
          "Segoe UI",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        serif: [
          "Iowan Old Style",
          "Palatino Linotype",
          "Book Antiqua",
          "Georgia",
          "serif",
        ],
        mono: [
          "JetBrains Mono",
          "SFMono-Regular",
          "Consolas",
          "Liberation Mono",
          "monospace",
        ],
      },
      boxShadow: {
        lift: "0 18px 40px -24px rgba(11, 21, 36, 0.35)",
      },
    },
  },
  plugins: [],
};

export default config;
