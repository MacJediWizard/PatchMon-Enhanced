/**
 * Settings > AI: provider setup (including a self-hosted server), the AI
 * notes on security switches, the daily token limit and today's use.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AiSettings from "../../pages/settings/AiSettings";
import { aiAPI } from "../../utils/api";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	aiAPI: {
		getSettings: vi.fn(),
		getProviders: vi.fn(),
		updateSettings: vi.fn(),
		testConnection: vi.fn(),
		getUsage: vi.fn(),
		getCommandPolicy: vi.fn(),
		updateCommandPolicy: vi.fn(),
	},
}));

const PROVIDERS = [
	{
		id: "openrouter",
		name: "OpenRouter",
		defaultModel: "router/default",
		models: [{ id: "router/default", name: "Router Default" }],
	},
	{
		id: "openai_compatible",
		name: "Self-hosted (OpenAI-compatible)",
		models: [],
		customModel: true,
		keyOptional: true,
		needsBaseURL: true,
	},
];

function settings(over = {}) {
	return {
		ai_enabled: true,
		ai_provider: "openrouter",
		ai_model: "router/default",
		ai_api_key_set: true,
		ai_api_key_invalid: false,
		ai_configured: true,
		ai_base_url: "",
		ai_insights_enabled: false,
		ai_triage_enabled: true,
		ai_brief_enabled: true,
		ai_correlation_enabled: true,
		ai_review_enabled: true,
		ai_accept_hints_enabled: false,
		ai_patch_priority_enabled: false,
		ai_config_explain_enabled: false,
		ai_incident_story_enabled: false,
		ai_security_ask_enabled: false,
		ai_daily_token_budget: 200000,
		...over,
	};
}

function renderPage() {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<AiSettings />
		</QueryClientProvider>,
	);
}

describe("AiSettings", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		aiAPI.getSettings.mockResolvedValue({ data: settings() });
		aiAPI.getProviders.mockResolvedValue({ data: { providers: PROVIDERS } });
		aiAPI.updateSettings.mockResolvedValue({ data: { success: true } });
		aiAPI.getCommandPolicy.mockResolvedValue({
			data: {
				level: "normal",
				allowlist: [{ pattern: "systemctl status", match: "prefix" }],
			},
		});
		aiAPI.updateCommandPolicy.mockImplementation((p) =>
			Promise.resolve({ data: p }),
		);
		aiAPI.getUsage.mockResolvedValue({
			data: {
				daily_token_budget: 200000,
				last_24h: [
					{
						feature: "triage",
						status: "ok",
						runs: 3,
						prompt_tokens: 900,
						completion_tokens: 100,
					},
				],
				budget: [
					{ feature: "triage", used: 1000, limit: 80000 },
					{ feature: "correlation", used: 0, limit: 40000 },
					{ feature: "review", used: 0, limit: 50000 },
					{ feature: "brief", used: 0, limit: 30000 },
				],
			},
		});
	});

	it("switching to a self-hosted server asks for its address before saving", async () => {
		renderPage();
		const provider = await screen.findByLabelText("Provider");
		await screen.findByRole("option", { name: "OpenRouter" });
		fireEvent.change(provider, { target: { value: "openai_compatible" } });
		// Nothing is saved yet: the server would reject it without an address.
		expect(aiAPI.updateSettings).not.toHaveBeenCalled();
		expect(screen.getByText("API Key (optional)")).toBeInTheDocument();

		const save = () =>
			screen
				.getAllByRole("button", { name: "Save" })
				.find((b) => b.closest("div.space-y-3"));
		expect(save()).toBeDisabled();
		fireEvent.change(screen.getByLabelText("Server address"), {
			target: { value: " http://10.0.0.5:11434/v1 " },
		});
		fireEvent.change(screen.getByLabelText("Model name"), {
			target: { value: "llama3.1:8b" },
		});
		fireEvent.click(save());
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_provider: "openai_compatible",
				ai_base_url: "http://10.0.0.5:11434/v1",
				ai_model: "llama3.1:8b",
			}),
		);
	});

	it("switching to a hosted provider saves it with its default model", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({
				ai_provider: "openai_compatible",
				ai_base_url: "http://10.0.0.5:11434/v1",
				ai_model: "llama3.1:8b",
			}),
		});
		renderPage();
		await screen.findByLabelText("Server address");
		fireEvent.change(screen.getByLabelText("Provider"), {
			target: { value: "openrouter" },
		});
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_provider: "openrouter",
				ai_model: "router/default",
			}),
		);
	});

	it("removes a saved key for a self-hosted server", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({
				ai_provider: "openai_compatible",
				ai_base_url: "http://10.0.0.5:11434/v1",
			}),
		});
		renderPage();
		fireEvent.click(await screen.findByRole("button", { name: /Remove/ }));
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_api_key_clear: true,
			}),
		);
	});

	it("shows why a save failed", async () => {
		aiAPI.updateSettings.mockRejectedValue(
			Object.assign(new Error("400"), {
				response: {
					status: 400,
					data: { error: "A self-hosted provider needs its server address" },
				},
			}),
		);
		renderPage();
		fireEvent.click(await screen.findByRole("switch", { name: "Turn on AI" }));
		expect(
			await screen.findByText(
				/A self-hosted provider needs its server address/,
			),
		).toBeInTheDocument();
	});

	it("feature switches wait for the AI notes switch", async () => {
		renderPage();
		const triage = await screen.findByRole("switch", {
			name: "Check security alerts",
		});
		expect(triage).toBeDisabled();
		fireEvent.click(
			screen.getByRole("switch", { name: "AI notes on security" }),
		);
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_insights_enabled: true,
			}),
		);
	});

	it("turns one AI note off", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({ ai_insights_enabled: true }),
		});
		renderPage();
		fireEvent.click(
			await screen.findByRole("switch", { name: "Daily look at each host" }),
		);
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_review_enabled: false,
			}),
		);
	});

	it("saves accept hint and patch note toggles", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({
				ai_insights_enabled: true,
				ai_patch_priority_enabled: true,
			}),
		});
		renderPage();
		fireEvent.click(
			await screen.findByRole("switch", { name: "Accept hints" }),
		);
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_accept_hints_enabled: true,
			}),
		);
		fireEvent.click(screen.getByRole("switch", { name: "Patch notes" }));
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_patch_priority_enabled: false,
			}),
		);
		expect(
			screen.getByText(/it never accepts anything for you/),
		).toBeInTheDocument();
	});

	it("new toggles default off and save", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({
				ai_insights_enabled: true,
				ai_config_explain_enabled: undefined,
				ai_incident_story_enabled: undefined,
			}),
		});
		renderPage();
		const explain = await screen.findByRole("switch", {
			name: "Change explanations",
		});
		const story = screen.getByRole("switch", { name: "Incident stories" });
		expect(explain).toHaveAttribute("aria-checked", "false");
		expect(story).toHaveAttribute("aria-checked", "false");
		expect(
			screen.getByText(/Password files are never read\./),
		).toBeInTheDocument();
		expect(
			screen.getByText(/the AI only writes the story/),
		).toBeInTheDocument();
		fireEvent.click(explain);
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_config_explain_enabled: true,
			}),
		);
		fireEvent.click(story);
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_incident_story_enabled: true,
			}),
		);
	});

	it("shows Questions toggle", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({
				ai_insights_enabled: true,
				ai_security_ask_enabled: undefined,
			}),
		});
		renderPage();
		const toggle = await screen.findByRole("switch", { name: "Questions" });
		expect(toggle).toHaveAttribute("aria-checked", "false");
		expect(
			screen.getByText(
				/the AI never sees the answers\. Your question is sent to your AI provider with host names, group names, addresses, e-mail addresses and domains replaced\. Other words, such as user names, are sent as typed\. The saved queries work without AI\./,
			),
		).toBeInTheDocument();
		fireEvent.click(toggle);
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_security_ask_enabled: true,
			}),
		);
	});

	it("says package names go to the provider", async () => {
		renderPage();
		expect(
			await screen.findByText(
				/Package names, versions and which ones are reachable from the network are sent to your AI provider/,
			),
		).toBeInTheDocument();
		expect(
			screen.getByText(/Turning on more notes gives each one a smaller share/),
		).toBeInTheDocument();
	});

	it("checks the daily token limit before saving it", async () => {
		renderPage();
		const input = await screen.findByLabelText("Daily token limit");
		expect(input).toHaveValue(200000);
		const save = () =>
			screen
				.getAllByRole("button", { name: "Save" })
				.find((b) => b.parentElement.contains(input));
		expect(save()).toBeDisabled();
		fireEvent.change(input, { target: { value: "5000" } });
		expect(save()).toBeDisabled();
		fireEvent.change(input, { target: { value: "500000" } });
		fireEvent.click(save());
		await waitFor(() =>
			expect(aiAPI.updateSettings).toHaveBeenCalledWith({
				ai_daily_token_budget: 500000,
			}),
		);
	});

	it("shows today's use per note and the last 24 hours", async () => {
		renderPage();
		expect(
			await screen.findByText("1,000 of 80,000 tokens"),
		).toBeInTheDocument();
		expect(
			screen.getByText(/Alert checks 3 ok \(1,000 tokens\)/),
		).toBeInTheDocument();
	});

	it("warns when AI notes are on but AI itself is off", async () => {
		aiAPI.getSettings.mockResolvedValue({
			data: settings({ ai_insights_enabled: true, ai_enabled: false }),
		});
		renderPage();
		expect(
			await screen.findByText(/Also switch on "Turn on AI" above/),
		).toBeInTheDocument();
	});

	it("saves the command policy level and allow list", async () => {
		renderPage();
		const first = await screen.findByLabelText("Command 1");
		expect(first).toHaveValue("systemctl status");
		expect(screen.getByLabelText("Match for command 1")).toHaveValue("prefix");
		const save = screen.getByRole("button", { name: "Save policy" });
		expect(save).toBeDisabled();
		fireEvent.click(screen.getByRole("radio", { name: /Strict/ }));
		fireEvent.click(screen.getByRole("button", { name: "Add command" }));
		fireEvent.change(screen.getByLabelText("Command 2"), {
			target: { value: "  uptime  " },
		});
		fireEvent.click(save);
		await waitFor(() =>
			expect(aiAPI.updateCommandPolicy).toHaveBeenCalledWith({
				level: "strict",
				allowlist: [
					{ pattern: "systemctl status", match: "prefix" },
					{ pattern: "uptime", match: "exact" },
				],
			}),
		);
		expect(await screen.findByText("Saved")).toBeInTheDocument();
	});

	it("will not save a duplicate or empty allow list entry", async () => {
		renderPage();
		await screen.findByLabelText("Command 1");
		fireEvent.click(screen.getByRole("button", { name: "Add command" }));
		const save = screen.getByRole("button", { name: "Save policy" });
		expect(screen.getByText("Enter a command")).toBeInTheDocument();
		expect(save).toBeDisabled();
		fireEvent.change(screen.getByLabelText("Command 2"), {
			target: { value: "systemctl status" },
		});
		expect(
			screen.getByText("This command is already on the list"),
		).toBeInTheDocument();
		expect(save).toBeDisabled();
		fireEvent.click(screen.getByRole("button", { name: "Remove command 2" }));
		expect(save).toBeDisabled();
		fireEvent.click(screen.getByRole("button", { name: "Remove command 1" }));
		fireEvent.click(save);
		await waitFor(() =>
			expect(aiAPI.updateCommandPolicy).toHaveBeenCalledWith({
				level: "normal",
				allowlist: [],
			}),
		);
	});

	it("says blocked commands are never allowed", async () => {
		renderPage();
		expect(
			await screen.findByText(/Blocked\s+commands are never allowed/),
		).toBeInTheDocument();
	});
});
