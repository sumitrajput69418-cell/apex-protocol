import type { Config } from 'tailwindcss';

const config: Config = {
  content: [
    './src/pages/**/*.{js,ts,jsx,tsx,mdx}',
    './src/components/**/*.{js,ts,jsx,tsx,mdx}',
    './src/app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        obsidian: {
          950: '#030712',
          900: '#070c18',
          850: '#0c1222',
          800: '#111827',
        },
        cyber: {
          cyan: '#00f0ff',
          amber: '#f59e0b',
          red: '#ef4444',
          emerald: '#10b981',
          slate: '#94a3b8',
        },
      },
      fontFamily: {
        mono: ['var(--font-jetbrains-mono)', 'JetBrains Mono', 'Consolas', 'Courier New', 'monospace'],
        display: ['var(--font-orbitron)', 'Orbitron', 'Segoe UI', 'sans-serif'],
        sans: ['var(--font-inter)', 'Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
      },
      boxShadow: {
        'neon-cyan': '0 0 15px rgba(0, 240, 255, 0.35)',
        'neon-amber': '0 0 15px rgba(245, 158, 11, 0.4)',
        'neon-red': '0 0 15px rgba(239, 68, 68, 0.45)',
        'neon-emerald': '0 0 15px rgba(16, 185, 129, 0.35)',
      },
      animation: {
        'pulse-fast': 'pulse 1s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'ping-slow': 'ping 2s cubic-bezier(0, 0, 0.2, 1) infinite',
      },
    },
  },
  plugins: [],
};

export default config;
