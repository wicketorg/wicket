import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { RouteErrorBoundary } from "./App";
import { createMockClients, renderApp } from "./test/mockClients";

function BrokenRoute(): never {
  throw new Error("Failed to fetch dynamically imported module");
}

describe("RouteErrorBoundary", () => {
  it("renders children when no error is thrown", () => {
    render(
      <RouteErrorBoundary>
        <div>Healthy route</div>
      </RouteErrorBoundary>,
    );

    expect(screen.getByText("Healthy route")).toBeInTheDocument();
  });

  it("catches render and chunk-load errors and reloads on button click", async () => {
    const user = userEvent.setup();
    const onReload = vi.fn();
    const consoleErrorSpy = vi
      .spyOn(console, "error")
      .mockImplementation(() => {});

    try {
      render(
        <RouteErrorBoundary onReload={onReload}>
          <BrokenRoute />
        </RouteErrorBoundary>,
      );

      expect(screen.getByRole("alert")).toHaveTextContent(
        /unable to load page/i,
      );

      const reloadButton = screen.getByRole("button", { name: "Reload app" });
      await user.click(reloadButton);

      expect(onReload).toHaveBeenCalledTimes(1);
    } finally {
      consoleErrorSpy.mockRestore();
    }
  });
});

describe("WicketApp loading status", () => {
  it("renders an accessible loading status with a Unicode ellipsis", () => {
    const { clients, auth } = createMockClients();
    auth.getAuthStatus.mockImplementation(() => new Promise(() => {}));

    renderApp(clients, "/");

    expect(screen.getByRole("status")).toHaveTextContent("Loading Wicket…");
  });
});
