import fs from "node:fs";
import path from "node:path";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import {
	ApplePushFields,
	applePushProblem,
	REPORT_CHANNELS,
} from "../../pages/settings/AlertChannels";
import { adminUsersAPI } from "../../utils/api";

vi.mock("../../utils/api", () => ({
	adminUsersAPI: { listForAssignment: vi.fn() },
	adminHostsAPI: {},
	hostGroupsAPI: {},
	notificationsAPI: {},
	formatRelativeTime: () => "",
}));
vi.mock("../../contexts/AuthContext", () => ({ useAuth: () => ({}) }));
vi.mock("../../contexts/ConfirmContext", () => ({ useConfirm: () => vi.fn() }));
vi.mock("../../contexts/ToastContext", () => ({ useToast: () => ({}) }));

const valid = {
	team_id: "ABCDE12345",
	key_id: "XYZ9876543",
	bundle_id: "com.example.patchmon",
	private_key: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
};

describe("applePushProblem", () => {
	it("accepts a complete config, or a saved key left blank", () => {
		expect(applePushProblem(valid)).toBe("");
		expect(
			applePushProblem({ ...valid, private_key: "", private_key_set: true }),
		).toBe("");
	});

	it.each([
		["team ID", { team_id: "abc" }, "Team ID"],
		["key ID", { key_id: "" }, "Key ID"],
		["bundle ID", { bundle_id: "patchmon" }, "Bundle ID"],
		["missing key", { private_key: "" }, ".p8"],
		["not a key", { private_key: "hello" }, "BEGIN PRIVATE KEY"],
	])("refuses a bad %s", (_name, change, want) => {
		expect(applePushProblem({ ...valid, ...change })).toContain(want);
	});
});

describe("REPORT_CHANNELS", () => {
	it("matches the channels the scheduled report worker sends through", () => {
		const go = fs.readFileSync(
			path.resolve(
				process.cwd(),
				"../server-source-code/internal/queue/scheduled_report_worker.go",
			),
			"utf8",
		);
		const sw = go.match(
			/switch strings\.ToLower\(dest\.ChannelType\) \{([\s\S]*?)default:/,
		)[1];
		const cases = [...sw.matchAll(/case "(\w+)"/g)].map((m) => m[1]);
		expect([...REPORT_CHANNELS].sort()).toEqual(cases.sort());
	});
});

describe("ApplePushFields", () => {
	const Harness = ({ initial }) => {
		const [config, setConfig] = useState(initial);
		return (
			<>
				<ApplePushFields
					config={config}
					updateConfig={(k, v) => setConfig((p) => ({ ...p, [k]: v }))}
				/>
				<output data-testid="config">{JSON.stringify(config)}</output>
			</>
		);
	};
	const show = (initial) => {
		const client = new QueryClient({
			defaultOptions: { queries: { retry: false } },
		});
		render(
			<QueryClientProvider client={client}>
				<Harness initial={initial} />
			</QueryClientProvider>,
		);
	};
	const config = () => JSON.parse(screen.getByTestId("config").textContent);

	it("keeps a saved key unless a new one is pasted", () => {
		adminUsersAPI.listForAssignment.mockResolvedValue({ data: { data: [] } });
		show({ private_key_set: true });
		const key = screen.getByLabelText(/APNs key/);
		expect(key.value).toBe("");
		expect(key.placeholder).toContain("Leave blank to keep it");
	});

	it("limits alerts to the people ticked", async () => {
		adminUsersAPI.listForAssignment.mockResolvedValue({
			data: {
				data: [
					{ id: "u1", username: "alex" },
					{ id: "u2", username: "sam" },
				],
			},
		});
		show({});
		expect(await screen.findByText(/Everyone with the app/)).toBeTruthy();
		fireEvent.click(await screen.findByLabelText("sam"));
		expect(config().user_ids).toEqual(["u2"]);
		expect(screen.getByText("Only the 1 person ticked.")).toBeTruthy();
		fireEvent.click(screen.getByLabelText("sam"));
		expect(config().user_ids).toEqual([]);
	});
});
