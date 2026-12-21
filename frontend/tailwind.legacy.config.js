/** @type {import('tailwindcss').Config} */
export default {
  content: ['./templates/**/*.html'],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#0f1117',
          surface: '#181a21',
          border: '#2d3139',
          text: '#e4e6eb',
          muted: '#9ca3af',
          critical: '#ef4444',
          high: '#f97316',
          medium: '#eab308',
          low: '#3b82f6',
          safe: '#22c55e',
        },
      },
    },
  },
  plugins: [],
}
