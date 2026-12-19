import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { AppShell } from "./AppShell";

describe("AppShell", () => {
  it("provides a skip-to-main link targeting the main landmark", () => {
    render(
      <MemoryRouter initialEntries={["/chats"]}>
        <AppShell>
          <h1>Chats</h1>
        </AppShell>
      </MemoryRouter>,
    );

    const skipLink = screen.getByRole("link", {
      name: /skip to main content/i,
    });
    const main = screen.getByRole("main");

    expect(skipLink).toHaveAttribute("href", "#main-content");
    expect(main).toHaveAttribute("id", "main-content");
  });

  it("hides decorative monograms and marks brand text as non-translatable", () => {
    render(
      <MemoryRouter initialEntries={["/chats"]}>
        <AppShell>
          <p>Body</p>
        </AppShell>
      </MemoryRouter>,
    );

    const monograms = screen.getAllByText("W");
    expect(monograms).toHaveLength(2);
    for (const monogram of monograms) {
      expect(monogram).toHaveAttribute("aria-hidden", "true");
    }

    const brandNames = screen.getAllByText("Wicket");
    expect(brandNames).toHaveLength(2);
    for (const brandName of brandNames) {
      expect(brandName).toHaveAttribute("translate", "no");
    }
  });
});
