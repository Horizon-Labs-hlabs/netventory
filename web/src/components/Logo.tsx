// Netventory mark: hexagon network, blue → green (recreated as SVG for crisp rendering on dark & light).
export function LogoMark({ size = 28, className = "" }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" className={className} aria-hidden="true">
      <defs>
        <linearGradient id="nvg" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#2f7fd8" />
          <stop offset="1" stopColor="#2fb36a" />
        </linearGradient>
      </defs>
      <path d="M32 4 56 18v28L32 60 8 46V18z" fill="none" stroke="url(#nvg)" strokeWidth="4.5" strokeLinejoin="round" />
      <g stroke="url(#nvg)" strokeWidth="3" strokeLinecap="round">
        <path d="M32 32 20 24M32 32l12-8M32 32v14" />
      </g>
      <g fill="url(#nvg)">
        <circle cx="32" cy="32" r="5.5" />
        <circle cx="20" cy="24" r="4" />
        <circle cx="44" cy="24" r="4" />
        <circle cx="32" cy="46" r="4" />
      </g>
    </svg>
  );
}

export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <span className={"font-head font-extrabold tracking-tight " + className}>
      Net<span className="bg-gradient-to-r from-net-blue to-net-green bg-clip-text text-transparent">ventory</span>
    </span>
  );
}
