/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#080b12',
        slatebase: '#0d111b',
        panel: '#121826',
        borderdim: '#1f293b',
      },
    },
  },
  plugins: [],
};
