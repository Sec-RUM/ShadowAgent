"use client";

import { useEffect, useId, useRef } from "react";
import { BrandMark } from "./brand";

const TAU = Math.PI * 2;
const { sin, cos } = Math;

// A fixed seed keeps the artwork stable across refreshes, resizing and theme changes.
function renderOrbit(element: HTMLCanvasElement) {
  const ctx = element.getContext("2d");
  if (!ctx) return;
  const scale = Math.min(2, Math.max(1, element.clientWidth * window.devicePixelRatio / 1000));
  element.width = Math.round(1000 * scale);
  element.height = Math.round(640 * scale);
  ctx.scale(scale, scale);
  ctx.translate(500, 320);
  ctx.globalCompositeOperation = "lighter";
  let seed = 71131;
  const random = () => {
    seed = Math.imul(1664525, seed) + 1013904223 | 0;
    return (seed >>> 0) / 4294967296;
  };
  function haze(x: number, y: number, radius: number, color: string) {
    const glow = ctx!.createRadialGradient(x, y, 0, x, y, radius);
    glow.addColorStop(0, color);
    glow.addColorStop(1, "transparent");
    ctx!.fillStyle = glow;
    ctx!.fillRect(x - radius, y - radius, radius * 2, radius * 2);
  }
  haze(-134, 92, 209, "#00776577");
  haze(124, -95, 221, "#1244de55");
  haze(-62, -118, 183, "#016e7155");
  haze(34, 68, 224, "#0654a632");

  const gradient = ctx.createLinearGradient(-199, 64, 199, -64);
  for (const [t, color] of [[0, "#30ffc2"], [.25, "#4ffff5"], [.51, "#92eeff"], [.7, "#48abff"], [1, "#736cff"]] as const) {
    gradient.addColorStop(t, color);
  }
  ctx.strokeStyle = gradient;
  ctx.fillStyle = gradient;
  ctx.rotate(-.43);

  // Project a twisted ribbon. Tight folds add light, wide sections separate into filaments.
  function strand(t: number, u: number, loose: number) {
    const phase = 3 * t + .5 * sin(2 * t) + u * 1.7;
    const radius = 205 + 24 * sin(3 * t - .85) + 34 * cos(phase) + loose;
    const depth = 59 * sin(phase) + 23 * cos(2 * t - 1.3);
    const k = 930 / (930 + depth);
    return [k * radius * cos(t), k * (.805 * radius * sin(t) + .58 * depth)];
  }

  for (let index = 0; index < 144; index++) {
    const u = index / 143 * 2 - 1;
    const wisp = index % 8 === 0;
    const loose = wisp ? random() * 52 - 14 : 0;
    ctx.beginPath();
    ctx.lineWidth = index % 11 === 0 ? 1.15 : .65;
    ctx.globalAlpha = wisp ? .15 : .075 + .12 * Math.pow(Math.abs(u), 6) + random() * .07;
    for (let i = 0; i <= 300; i++) {
      const [x, y] = strand(i / 300 * TAU, u, loose);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }
  for (let i = 0; i < 11200; i++) {
    const t = random() * TAU;
    const loose = 155 * random() ** 4;
    const [x, y] = strand(t, random() * 2.5 - 1.25, loose);
    const size = .3 + random() ** 4 * 1.75;
    ctx.globalAlpha = .08 + random() * .64;
    ctx.fillRect(x, y, size, size);
  }
  // Two bundles enter from opposite sides. The core is clear for the mark.
  for (const direction of [-1, 1]) {
    for (let j = 0; j < 75; j++) {
      const u = j / 74;
      ctx.beginPath();
      ctx.moveTo(direction * 640, direction * (260 - 190 * u));
      ctx.bezierCurveTo(direction * 388, direction * (160 - 290 * u), direction * (273 + 54 * u),
        direction * (24 + 74 * u), direction * (127 + 48 * u), direction * (-96 + 32 * u));
      ctx.lineWidth = .65;
      ctx.globalAlpha = random() ** 2 * .18 + .023;
      ctx.stroke();
      for (let k = 0; k < 19; k++) {
        const t = random();
        const a = 1 - t;
        const x = 640 * a ** 3 + 3 * a * a * t * 388 + 3 * a * t * t * (273 + 54 * u) + t ** 3 * (127 + 48 * u);
        const y = (260 - 190 * u) * a ** 3 + 3 * a * a * t * (160 - 290 * u) + 3 * a * t * t * (24 + 74 * u) - t ** 3 * (96 - 32 * u);
        const r = .3 + random() ** 3 * 2.2;
        ctx.globalAlpha = random() * .65;
        ctx.fillRect(direction * x, direction * y + random() * 10, r, r);
      }
    }
  }
}

export function GatewayIllustration() {
  const canvas = useRef<HTMLCanvasElement>(null);
  const id = useId();
  useEffect(() => {
    const node = canvas.current;
    if (!node) return;
    const observer = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      renderOrbit(node);
      observer.disconnect();
    });
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  return <div className="gateway-art" aria-hidden>
    <canvas ref={canvas} />
    <svg className="orbital-trace" viewBox="-500 -320 1000 640" fill="none">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          <stop stopColor="#edfffd" /><stop offset=".4" stopColor="#70fff0" /><stop offset="1" stopColor="#659eff" />
        </linearGradient>
      </defs>
      <g stroke={"url(#" + id + ")"}>
        <circle r="121" strokeOpacity=".28" strokeDasharray="1 5" strokeWidth="4" />
        <circle r="131" strokeOpacity=".27" />
        <circle r="131" strokeWidth="2" className="orbit-scan" pathLength="100" strokeDasharray="8 28 1 5 1 57" />
        <circle r="283" strokeOpacity=".18" strokeDasharray="1 7" strokeWidth="3" />
        <circle r="283" strokeWidth="2" className="orbit-scan is-outer" pathLength="100" strokeDasharray="3 40 7 50" />
      </g>
    </svg>
    <div className="orbit-core"><BrandMark /></div>
  </div>;
}
