import { clsx } from "clsx";

export function HudPanel({
  title,
  kicker,
  children,
  className,
  crimson,
  right,
}: {
  title?: string;
  kicker?: string;
  children: React.ReactNode;
  className?: string;
  crimson?: boolean;
  right?: React.ReactNode;
}) {
  return (
    <section className={clsx("hud overflow-hidden", crimson && "hud-crimson", className)}>
      {(title || kicker) && (
        <header className="flex items-center justify-between gap-3 border-b border-teal/10 px-3 py-2">
          <div>
            {kicker && <div className="kicker">{kicker}</div>}
            {title && <div className="text-sm font-medium tracking-wide text-ice">{title}</div>}
          </div>
          {right}
        </header>
      )}
      <div className="relative p-3">{children}</div>
    </section>
  );
}
