import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Avatar, getInitials } from "./Avatar";

describe("getInitials", () => {
  it("extracts first and last initials for multi-word names", () => {
    expect(getInitials("Maya Chen")).toBe("MC");
    expect(getInitials("Alex Jordan Rivera")).toBe("AR");
  });

  it("extracts up to two uppercase characters for single-word names", () => {
    expect(getInitials("Dad")).toBe("DA");
    expect(getInitials("a")).toBe("A");
  });

  it("trims and collapses extra whitespace", () => {
    expect(getInitials("  sam   okafor  ")).toBe("SO");
  });

  it("falls back to question mark for empty or whitespace-only names", () => {
    expect(getInitials("")).toBe("?");
    expect(getInitials("   ")).toBe("?");
  });
});

describe("Avatar", () => {
  it("renders decorative initials with default md size", () => {
    const { container } = render(<Avatar name="Maya Chen" />);
    const el = container.firstElementChild;

    expect(el).toHaveTextContent("MC");
    expect(el).toHaveAttribute("aria-hidden", "true");
    expect(el).toHaveClass("h-10", "w-10", "bg-wk-soft", "text-wk-soft-text");
  });

  it("supports sm and lg sizes and custom className", () => {
    const { container: smContainer } = render(
      <Avatar name="Sam" size="sm" className="ring-1" />,
    );
    expect(smContainer.firstElementChild).toHaveClass("h-8", "w-8", "ring-1");

    const { container: lgContainer } = render(
      <Avatar name="Sam Okafor" size="lg" />,
    );
    expect(lgContainer.firstElementChild).toHaveClass("h-11", "w-11");
  });

  it("defaults to circle shape and supports group rounded-square shape", () => {
    const { container: circleContainer } = render(<Avatar name="Bob" />);
    expect(circleContainer.firstElementChild).toHaveClass("rounded-full");

    const { container: groupContainer } = render(
      <Avatar name="Weekend Crew" shape="group" />,
    );
    expect(groupContainer.firstElementChild).toHaveClass("rounded-[12px]");
    expect(groupContainer.firstElementChild).not.toHaveClass("rounded-full");
  });
});
