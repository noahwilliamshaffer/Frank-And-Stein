import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        // GungnirPT trust palette — matches the spec §9 + report badge colours.
        verification: {
          unverified: "#dc2626",       // red-600
          tool: "#ca8a04",             // yellow-600
          ai: "#ea580c",               // orange-600
          human: "#16a34a",            // green-600
          client: "#0891b2",           // cyan-600
        },
        risk: {
          R0: "#64748b",
          R1: "#0891b2",
          R2: "#0284c7",
          R3: "#ca8a04",
          R4: "#ea580c",
          R5: "#dc2626",
        },
      },
    },
  },
  plugins: [],
};

export default config;
