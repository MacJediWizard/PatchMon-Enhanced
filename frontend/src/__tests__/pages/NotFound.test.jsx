/**
 * The catch-all page and the /alerts redirect. App.jsx itself is checked at
 * source level so this test does not have to load every lazy page.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen } from "@testing-library/react";
import {
	MemoryRouter,
	Outlet,
	Route,
	Routes,
	useLocation,
} from "react-router-dom";
import { describe, expect, it } from "vitest";
import NotFound, { AlertsRedirect } from "../../pages/NotFound";

function Where() {
	const l = useLocation();
	return <div data-testid="where">{`${l.pathname}${l.search}`}</div>;
}

// The same shape as App.jsx: a layout with pages, settings nested inside.
function renderAt(path, entries) {
	return render(
		<MemoryRouter initialEntries={entries ?? [path]}>
			<Routes>
				<Route
					element={
						<div data-testid="layout">
							<Outlet />
						</div>
					}
				>
					<Route path="/" element={<div>Dashboard page</div>} />
					<Route path="/reporting" element={<Where />} />
					<Route path="/alerts" element={<AlertsRedirect />} />
					<Route
						path="/settings"
						element={
							<div data-testid="settings-shell">
								<Outlet />
							</div>
						}
					>
						<Route path="users" element={<div>Users page</div>} />
						<Route path="*" element={<NotFound />} />
					</Route>
					<Route path="*" element={<NotFound />} />
				</Route>
			</Routes>
		</MemoryRouter>,
	);
}

describe("NotFound", () => {
	it("shows the missing address inside the layout", () => {
		renderAt("/no/such/page");
		expect(screen.getByTestId("layout")).toBeInTheDocument();
		expect(screen.getByText("Page not found")).toBeInTheDocument();
		expect(screen.getByText("/no/such/page")).toBeInTheDocument();
		expect(
			screen.getByRole("link", { name: "Go to the dashboard" }),
		).toHaveAttribute("href", "/");
	});

	it("keeps unknown settings pages inside the settings shell", () => {
		renderAt("/settings/bogus");
		expect(screen.getByTestId("settings-shell")).toBeInTheDocument();
		expect(screen.getByText("Page not found")).toBeInTheDocument();
	});

	it("goes back to the previous page", () => {
		renderAt(null, ["/", "/nowhere"]);
		fireEvent.click(screen.getByRole("button", { name: "Back" }));
		expect(screen.getByText("Dashboard page")).toBeInTheDocument();
	});
});

describe("AlertsRedirect", () => {
	it("sends /alerts to the alerts tab of Reporting", () => {
		renderAt("/alerts");
		expect(screen.getByTestId("where")).toHaveTextContent(
			"/reporting?tab=alerts",
		);
	});

	it("keeps the filters and ignores any other tab", () => {
		renderAt("/alerts?severity=critical&tab=hosts&status=open");
		expect(screen.getByTestId("where")).toHaveTextContent(
			"/reporting?tab=alerts&severity=critical&status=open",
		);
	});
});

describe("App.jsx routes", () => {
	const src = readFileSync(resolve(__dirname, "../../App.jsx"), "utf8");

	it("puts the catch-all last under settings and last in the layout", () => {
		const settingsClose = src.indexOf(
			"</Route>",
			src.indexOf('path="/settings"'),
		);
		const beforeSettingsClose = src.slice(0, settingsClose).trimEnd();
		expect(
			beforeSettingsClose.endsWith('<Route path="*" element={<NotFound />} />'),
		).toBe(true);

		const routesClose = src.lastIndexOf("</Routes>");
		const layoutClose = src.lastIndexOf("</Route>", routesClose);
		expect(
			src
				.slice(0, layoutClose)
				.trimEnd()
				.endsWith('<Route path="*" element={<NotFound />} />'),
		).toBe(true);
		expect(src.match(/path="\*"/g)).toHaveLength(2);
	});

	it("routes /alerts and the framework pages", () => {
		expect(src).toMatch(/path="\/alerts"[\s\S]{0,200}<AlertsRedirect \/>/);
		expect(src).toMatch(
			/path="\/compliance\/frameworks\/:frameworkId"[\s\S]{0,300}<ComplianceFrameworkDetail \/>/,
		);
		expect(src).toMatch(
			/path="\/compliance\/frameworks\/:frameworkId\/controls\/:controlId"[\s\S]{0,300}<ComplianceControlDetail \/>/,
		);
	});
});
