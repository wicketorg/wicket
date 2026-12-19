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

  it("applies viewport-locked flex layout only on chat thread routes", () => {
    const { container: chatsContainer, unmount } = render(
      <MemoryRouter initialEntries={["/chats"]}>
        <AppShell>
          <h1>Chats</h1>
        </AppShell>
      </MemoryRouter>,
    );

    const chatsRoot = chatsContainer.firstElementChild;
    const chatsMain = screen.getByRole("main");
    expect(chatsRoot).toHaveClass("min-h-dvh");
    expect(chatsRoot).not.toHaveClass("h-dvh", "overflow-hidden");
    expect(chatsMain).not.toHaveClass("min-h-0");

    unmount();

    const { container: chatContainer } = render(
      <MemoryRouter initialEntries={["/chat/conv-1"]}>
        <AppShell>
          <div>Thread</div>
        </AppShell>
      </MemoryRouter>,
    );

    const chatRoot = chatContainer.firstElementChild;
    const chatMain = screen.getByRole("main");
    expect(chatRoot).toHaveClass("h-dvh", "overflow-hidden");
    expect(chatRoot).not.toHaveClass("min-h-dvh");
    expect(chatMain).toHaveClass("flex", "min-h-0", "flex-col");
  });
});
