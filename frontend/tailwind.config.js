/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        surface: {
          base:   '#f4f6fb',
          paper:  '#ffffff',
          raised: '#edf0f8',
          inset:  '#e2e7f2',
        },
        primary: {
          DEFAULT: '#1a3fad',
          light:   '#2563eb',
          muted:   '#dbeafe',
        },
        danger:  { DEFAULT: '#c8192a', muted: '#fde8ea' },
        warning: { DEFAULT: '#c2690a', muted: '#fef3c7' },
        success: { DEFAULT: '#146b38', muted: '#d1fae5' },
      },
      fontFamily: {
        mono:    ['"IBM Plex Mono"', '"Fira Code"', 'monospace'],
        display: ['"IBM Plex Sans"', 'system-ui', 'sans-serif'],
        body:    ['"IBM Plex Sans"', 'system-ui', 'sans-serif'],
      },
      fontSize: {
        'base': '17px',
      },
      boxShadow: {
        xs:   '0 1px 3px rgba(10,15,46,0.07)',
        sm:   '0 2px 8px rgba(10,15,46,0.08), 0 0 0 1px rgba(10,15,46,0.05)',
        md:   '0 6px 20px rgba(10,15,46,0.10), 0 1px 4px rgba(10,15,46,0.06)',
        lg:   '0 12px 36px rgba(10,15,46,0.12), 0 3px 8px rgba(10,15,46,0.07)',
        blue: '0 6px 20px rgba(26,63,173,0.25)',
      },
      borderRadius: {
        sm:  '8px',
        md:  '12px',
        lg:  '16px',
        xl:  '20px',
      },
      animation: {
        'fade-in':  'fadeIn 0.4s ease-out both',
        'fade-up':  'fadeUp 0.45s ease-out both',
        'spin':     'spin 1s linear infinite',
        'shimmer':  'shimmer 1.5s ease infinite',
      },
      keyframes: {
        fadeIn:  { from: { opacity: 0, transform: 'translateY(8px)' },  to: { opacity: 1, transform: 'translateY(0)' } },
        fadeUp:  { from: { opacity: 0, transform: 'translateY(16px)' }, to: { opacity: 1, transform: 'translateY(0)' } },
        shimmer: { from: { backgroundPosition: '-200% 0' }, to: { backgroundPosition: '200% 0' } },
      },
    },
  },
  plugins: [],
}
