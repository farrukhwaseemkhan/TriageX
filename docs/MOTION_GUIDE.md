# Motion Guide & Design Tokens

## Duration & Easing Tokens (`src/index.css`)
- `--motion-fast`: `120ms` (presses, toggles, hover highlights)
- `--motion-base`: `220ms` (route fade-through, drawers, panels)
- `--motion-slow`: `400ms` (subtle KPI count-up on first view)
- `--motion-ease`: `cubic-bezier(0.16, 1, 0.3, 1)`

## Motion Levels (`MotionProvider`)
- **Full**: Standard transitions + gentle 6px vertical settle + KPI count-up.
- **Reduced**: Respects `prefers-reduced-motion` and removes spatial movement while keeping instant/subtle opacity feedback.
- **Calm**: Soft 120ms opacity fades only for focused reading.

## Rules
- Animate compositor-friendly properties (`transform`, `opacity`) only.
- Never hide confidential data or authorization states behind animations.
- Zero decorative pulsing dots on static headings or rows.
- Maintain WCAG AA contrast (≥4.5:1) in both Light and Dark themes.
