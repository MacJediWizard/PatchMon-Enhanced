/**
 * Alert routes can go to any destination; scheduled reports only to the
 * channels the report worker sends through. Routes keep their match_rules and
 * save "Also send when it clears".
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
	EVENT_TYPES,
	ReportModal,
	RouteModal,
} from "../../pages/settings/AlertChannels";
import { SECURITY_MONITOR_ALERT_TYPES } from "../../pages/settings/AlertSettings";

vi.mock("../../utils/api", () => ({
	adminUsersAPI: {},
	adminHostsAPI: {},
	alertsAPI: {},
	hostGroupsAPI: {},
	notificationsAPI: {},
	settingsAPI: {},
	formatRelativeTime: () => "",
}));
vi.mock("../../contexts/AuthContext", () => ({ useAuth: () => ({}) }));
vi.mock("../../contexts/ConfirmContext", () => ({ useConfirm: () => vi.fn() }));
vi.mock("../../contexts/ToastContext", () => ({
	useToast: () => ({ warning: vi.fn(), success: vi.fn(), error: vi.fn() }),
}));

const destinations = [
	{ id: "d-hook", display_name: "Ops hook", channel_type: "webhook" },
	{ id: "d-mail", display_name: "Ops mail", channel_type: "email" },
	{ id: "d-ntfy", display_name: "Phone ntfy", channel_type: "ntfy" },
	{ id: "d-apple", display_name: "iPhone app", channel_type: "apple_push" },
	{ id: "d-int", display_name: "Inbox", channel_type: "internal" },
];

function renderRoute(editingRoute, onSave = vi.fn()) {
	render(
		<RouteModal
			isOpen
			onClose={vi.fn()}
			onSave={onSave}
			editingRoute={editingRoute}
			destinations={destinations}
			hostGroups={[]}
			hosts={[]}
			isPending={false}
		/>,
	);
	return onSave;
}

const clearBox = () =>
	screen.getByRole("checkbox", { name: "Also send when it clears" });

describe("RouteModal", () => {
	it("offers every destination type, including apple_push and internal", () => {
		renderRoute(null);
		for (const d of destinations) {
			expect(
				screen.getByRole("option", {
					name: `${d.display_name} (${d.channel_type})`,
				}),
			).toBeInTheDocument();
		}
	});

	it("sends clears by default and saves the choice in match_rules", () => {
		const onSave = renderRoute(null);
		fireEvent.change(screen.getAllByRole("combobox")[0], {
			target: { value: "d-apple" },
		});
		expect(clearBox()).toBeChecked();
		fireEvent.click(clearBox());
		fireEvent.click(screen.getByRole("button", { name: "Add" }));
		expect(onSave).toHaveBeenCalledWith(
			expect.objectContaining({
				destination_id: "d-apple",
				match_rules: { include_resolved: false },
			}),
		);
	});

	it("keeps other match_rules keys and reads a saved false", () => {
		const onSave = renderRoute({
			id: "r1",
			destination_id: "d-hook",
			event_types: ["security_attacker_contact"],
			match_rules: { include_resolved: false, tag: "ops" },
		});
		expect(clearBox()).not.toBeChecked();
		fireEvent.click(clearBox());
		fireEvent.click(screen.getByRole("button", { name: "Save" }));
		expect(onSave.mock.calls[0][0].match_rules).toEqual({
			include_resolved: true,
			tag: "ops",
		});
	});

	it("reads match_rules sent as a JSON string", () => {
		renderRoute({
			id: "r2",
			destination_id: "d-hook",
			match_rules: '{"include_resolved":false}',
		});
		expect(clearBox()).not.toBeChecked();
	});

	it("explains that Internal Alerts handles clears itself", () => {
		renderRoute({ id: "r3", destination_id: "d-int" });
		expect(clearBox()).toBeDisabled();
		expect(
			screen.getByText("Internal Alerts records clears on the original alert."),
		).toBeInTheDocument();
	});
});

describe("ReportModal", () => {
	it("lists only webhook, email and ntfy destinations", () => {
		render(
			<ReportModal
				isOpen
				onClose={vi.fn()}
				onSave={vi.fn()}
				editingReport={null}
				destinations={destinations}
				hostGroups={[]}
				isPending={false}
			/>,
		);
		expect(screen.getByText("Ops hook")).toBeInTheDocument();
		expect(screen.getByText("Ops mail")).toBeInTheDocument();
		expect(screen.getByText("Phone ntfy")).toBeInTheDocument();
		expect(screen.queryByText("iPhone app")).not.toBeInTheDocument();
		expect(screen.queryByText("Inbox")).not.toBeInTheDocument();
	});

	it("drops saved destinations reports cannot use", () => {
		const onSave = vi.fn();
		render(
			<ReportModal
				isOpen
				onClose={vi.fn()}
				onSave={onSave}
				editingReport={{
					id: "rep1",
					name: "Weekly",
					cron_expr: "0 8 * * 1",
					destination_ids: ["d-hook", "d-apple", "d-int"],
					definition: {},
				}}
				destinations={destinations}
				hostGroups={[]}
				isPending={false}
			/>,
		);
		fireEvent.click(screen.getByRole("button", { name: "Save" }));
		expect(onSave.mock.calls[0][0].destination_ids).toEqual(["d-hook"]);
	});

	it("says what to add when no destination can take reports", () => {
		render(
			<ReportModal
				isOpen
				onClose={vi.fn()}
				onSave={vi.fn()}
				editingReport={null}
				destinations={destinations.slice(3)}
				hostGroups={[]}
				isPending={false}
			/>,
		);
		expect(
			screen.getByText(/Add a webhook, email or ntfy destination first/),
		).toBeInTheDocument();
	});
});

describe("new security alert types", () => {
	const types = [
		"security_suspicious_process",
		"security_config_world_writable",
		"security_attacker_contact",
		"security_new_outbound",
		"security_ssh_key_change",
		"security_unit_change",
		"security_new_kernel_module",
		"security_kernel_taint",
		"security_setuid_change",
		"security_listener_missing",
		"security_mac_denial",
		"security_config_perm_change",
		"security_sensitive_file_change",
	];

	it("can be routed, with their cleared events", () => {
		const values = EVENT_TYPES.map((e) => e.value);
		for (const t of types) {
			expect(values).toContain(t);
			expect(values).toContain(`${t}_resolved`);
		}
	});

	it("appear in alert settings", () => {
		expect(SECURITY_MONITOR_ALERT_TYPES).toEqual(expect.arrayContaining(types));
	});
});
