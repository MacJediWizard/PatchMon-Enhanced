import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import CheckNowButton, {
	CHECK_NOW_OUTCOMES,
	checkNowSummary,
} from "../../components/security/CheckNowButton";
import { adminHostsAPI, securityAPI } from "../../utils/api";

const toast = vi.hoisted(() => ({
	success: vi.fn(),
	warning: vi.fn(),
	error: vi.fn(),
}));
vi.mock("../../contexts/ToastContext", () => ({ useToast: () => toast }));
vi.mock("../../utils/api", async (importOriginal) => {
	const actual = await importOriginal();
	return {
		...actual,
		adminHostsAPI: { securityCheckNow: vi.fn() },
		securityAPI: { checkNow: vi.fn() },
	};
});

const renderButton = (props) =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { mutations: { retry: false } } })
			}
		>
			<CheckNowButton {...props} />
		</QueryClientProvider>,
	);

beforeEach(() => {
	vi.clearAllMocks();
});

describe("checkNowSummary", () => {
	it("counts queued and already queued together", () => {
		expect(checkNowSummary({ queued: 2, already_queued: 1, offline: 0 })).toBe(
			"3 hosts asked to check now.",
		);
	});
	it("names offline and failed hosts", () => {
		expect(
			checkNowSummary({ queued: 1, already_queued: 0, offline: 2, failed: 1 }),
		).toBe("1 host asked to check now, 2 offline, 1 could not be asked.");
	});
	it("names hosts whose agent is too old, and says how to fix it", () => {
		expect(
			checkNowSummary({
				queued: 1,
				already_queued: 0,
				offline: 0,
				unsupported: 1,
			}),
		).toBe(
			"1 host asked to check now, 1 with an agent too old to check now. To check it, update the PatchMon agent.",
		);
		expect(checkNowSummary({ queued: 0, unsupported: 2 })).toBe(
			"2 with an agent too old to check now. To check them, update the PatchMon agent.",
		);
	});
	it("counts hosts that were skipped", () => {
		expect(checkNowSummary({ queued: 1, skipped: ["a", "b"] })).toBe(
			"1 host asked to check now, 2 skipped because the watchdog is off or the host is gone.",
		);
	});
	it("says so when there was nothing to check", () => {
		expect(checkNowSummary({ queued: 0, offline: 0 })).toBe(
			"No watched hosts to check.",
		);
	});
});

describe("CHECK_NOW_OUTCOMES", () => {
	it("has words for every answer the server gives", () => {
		expect(Object.keys(CHECK_NOW_OUTCOMES).sort()).toEqual([
			"already_queued",
			"failed",
			"offline",
			"queued",
			"unsupported",
		]);
		expect(CHECK_NOW_OUTCOMES.unsupported.label).toContain(
			"update the PatchMon agent",
		);
	});
});

describe("CheckNowButton", () => {
	it("asks one host and tells you when its agent is too old", async () => {
		adminHostsAPI.securityCheckNow.mockResolvedValue({
			data: { status: "unsupported" },
		});
		renderButton({ hostId: "h1" });
		fireEvent.click(screen.getByRole("button", { name: "Check now" }));
		await waitFor(() =>
			expect(toast.warning).toHaveBeenCalledWith(
				"This host's agent is too old to check now. To use this, update the PatchMon agent.",
			),
		);
		expect(adminHostsAPI.securityCheckNow).toHaveBeenCalledWith("h1");
		expect(securityAPI.checkNow).not.toHaveBeenCalled();
	});

	it("sends only the chosen hosts and passes back each result", async () => {
		const answer = {
			queued: 1,
			already_queued: 0,
			offline: 0,
			unsupported: 1,
			failed: 0,
			results: [
				{ host_id: "a", status: "queued" },
				{ host_id: "b", status: "unsupported" },
			],
		};
		securityAPI.checkNow.mockResolvedValue({ data: answer });
		const onResults = vi.fn();
		renderButton({ hostIds: ["a", "b"], onResults });
		fireEvent.click(
			screen.getByRole("button", { name: "Check 2 selected now" }),
		);
		await waitFor(() => expect(onResults).toHaveBeenCalledWith(answer));
		expect(securityAPI.checkNow).toHaveBeenCalledWith(["a", "b"]);
		expect(toast.warning).toHaveBeenCalledWith(checkNowSummary(answer));
		expect(toast.success).not.toHaveBeenCalled();
	});

	it("cannot be pressed with nothing selected", () => {
		renderButton({ hostIds: [] });
		expect(
			screen.getByRole("button", { name: "Check selected now" }),
		).toBeDisabled();
	});

	it("asks every watched host with no hosts given", async () => {
		securityAPI.checkNow.mockResolvedValue({
			data: { queued: 3, already_queued: 0, offline: 0, failed: 0 },
		});
		renderButton({});
		fireEvent.click(screen.getByRole("button", { name: "Check all now" }));
		await waitFor(() =>
			expect(toast.success).toHaveBeenCalledWith("3 hosts asked to check now."),
		);
		expect(securityAPI.checkNow).toHaveBeenCalledWith();
	});
});
