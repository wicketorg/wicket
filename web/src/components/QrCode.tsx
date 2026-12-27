import { useMemo } from "react";
import { encode } from "uqr";

export interface QrCodeProps {
  value: string;
  label: string;
  size?: number;
  className?: string;
}

export function QrCode({ value, label, size = 208, className }: QrCodeProps) {
  const { total, pathData } = useMemo(() => {
    const matrix = encode(value, { ecc: "M" });
    const border = 2;
    const parts: string[] = [];
    for (let y = 0; y < matrix.size; y++) {
      const row = matrix.data[y];
      if (!row) {
        continue;
      }
      for (let x = 0; x < matrix.size; x++) {
        if (row[x]) {
          parts.push(`M${x + border} ${y + border}h1v1h-1z`);
        }
      }
    }
    return {
      total: matrix.size + border * 2,
      pathData: parts.join(""),
    };
  }, [value]);

  return (
    <div
      className={`inline-flex items-center justify-center rounded-xl border border-wk-line bg-white p-3 ${className ?? ""}`}
    >
      <svg
        role="img"
        aria-label={label}
        width={size}
        height={size}
        viewBox={`0 0 ${total} ${total}`}
        shapeRendering="crispEdges"
      >
        <rect x={0} y={0} width={total} height={total} fill="#ffffff" />
        <path d={pathData} fill="#111827" />
      </svg>
    </div>
  );
}
