export interface AvatarProps {
  name: string;
  size?: "sm" | "md" | "lg";
  shape?: "circle" | "group";
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<AvatarProps["size"]>, string> = {
  sm: "h-8 w-8 text-xs",
  md: "h-10 w-10 text-sm",
  lg: "h-11 w-11 text-base",
};

const SHAPE_CLASSES: Record<NonNullable<AvatarProps["shape"]>, string> = {
  circle: "rounded-full",
  group: "rounded-[12px]",
};

export function getInitials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) {
    return "?";
  }
  const first = words[0];
  if (!first) {
    return "?";
  }
  if (words.length === 1) {
    return Array.from(first).slice(0, 2).join("").toUpperCase();
  }
  const last = words[words.length - 1] ?? "";
  const firstChar = Array.from(first)[0] ?? "";
  const lastChar = Array.from(last)[0] ?? "";
  return `${firstChar}${lastChar}`.toUpperCase();
}

export function Avatar({
  name,
  size = "md",
  shape = "circle",
  className,
}: AvatarProps) {
  const classes = [
    "inline-flex shrink-0 select-none items-center justify-center bg-wk-soft font-semibold text-wk-soft-text",
    SHAPE_CLASSES[shape],
    SIZE_CLASSES[size],
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <span aria-hidden="true" className={classes}>
      {getInitials(name)}
    </span>
  );
}
