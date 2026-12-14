import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
	AlertTriangle,
	Bot,
	Check,
	Eye,
	EyeOff,
	Loader2,
	RefreshCw,
	ShieldCheck,
	Sparkles,
	Trash2,
	X,
} from "lucide-react";
import { useState } from "react";
import { CommandPolicyCard } from "../../components/settings/CommandPolicyCard";
import { aiAPI, formatError } from "../../utils/api";

const SELF_HOSTED = "openai_compatible";
const MIN_BUDGET = 10_000;
const MAX_BUDGET = 50_000_000;

const PROVIDER_TEXT = {
	openrouter: "Access multiple AI models through a single API",
	anthropic: "Direct access to Anthropic Claude models",
	openai: "Direct access to OpenAI GPT models",
	gemini: "Direct access to Google Gemini models",
	[SELF_HOSTED]:
		"Your own AI server, such as Ollama, LM Studio or vLLM. Nothing leaves your network.",
};

const KEY_LINKS = {
	openrouter: ["https://openrouter.ai/keys", "openrouter.ai/keys"],
	anthropic: [
		"https://console.anthropic.com/settings/keys",
		"console.anthropic.com",
	],
	openai: ["https://platform.openai.com/api-keys", "platform.openai.com"],
	gemini: ["https://aistudio.google.com/apikey", "aistudio.google.com"],
};

const INSIGHT_FEATURES = [
	{
		key: "ai_triage_enabled",
		feature: "triage",
		label: "Check security alerts",
		text: "Before a security alert is sent, the AI adds a short note on what it likely means and what to look at first.",
	},
	{
		key: "ai_brief_enabled",
		feature: "brief",
		label: "Security summary",
		text: "Adds a written summary to scheduled reports with the Security watchdog section, and to Reporting > Insights on request.",
	},
	{
		key: "ai_correlation_enabled",
		feature: "correlation",
		label: "Name incidents",
		text: "When the same problem shows up on several hosts, the AI gives it a plain name and a one-line summary.",
	},
	{
		key: "ai_review_enabled",
		feature: "review",
		label: "Daily look at each host",
		text: "Once a day the AI looks over each watched host for patterns a single alert would miss.",
	},
	{
		key: "ai_accept_hints_enabled",
		feature: "accept_hint",
		label: "Accept hints",
		text: "When you click Ask AI on a new connection or listening port, the AI reads the facts PatchMon gathered and gives its opinion on whether it looks expected. PatchMon will not let it call something expected unless the facts back that up, and it never accepts anything for you.",
	},
	{
		key: "ai_patch_priority_enabled",
		feature: "patch_priority",
		label: "Patch notes",
		text: "When you click Explain on a host's patch list, the AI says why the top updates matter. The order never comes from the AI. Package names, versions and which ones are reachable from the network are sent to your AI provider.",
	},
	{
		key: "ai_config_explain_enabled",
		feature: "config_explain",
		label: "Change explanations",
		text: "When you click Ask AI on a changed SSH, sudo, PAM, cron or systemd file, the AI explains the change and whether it weakens security. The changed lines are sent to your AI provider after PatchMon hides passwords, keys and tokens and replaces user, host and domain names. Password files are never read.",
	},
	{
		key: "ai_incident_story_enabled",
		feature: "incident_story",
		label: "Incident stories",
		text: "When you click Ask AI on an incident's timeline, the AI tells what happened across the hosts in order. The timeline and the patterns come from PatchMon's own rules; the AI only writes the story. Event details are sent to your AI provider with names replaced.",
	},
	{
		key: "ai_security_ask_enabled",
		feature: "security_ask",
		label: "Questions",
		text: "Ask a security question in plain English. The AI only chooses one of PatchMon's saved queries and fills in its options; PatchMon runs the query itself with the asker's permissions and the AI never sees the answers. Your question is sent to your AI provider with host names, group names, addresses, e-mail addresses and domains replaced. Other words, such as user names, are sent as typed. The saved queries work without AI.",
	},
];

const FEATURE_NAMES = {
	triage: "Alert checks",
	brief: "Summaries",
	correlation: "Incident names",
	review: "Daily looks",
	accept_hint: "Accept hints",
	patch_priority: "Patch notes",
	config_explain: "Change explanations",
	incident_story: "Incident stories",
	security_ask: "Questions",
};

const inputClass =
	"w-full px-3 py-2 bg-white dark:bg-secondary-900 border border-secondary-300 dark:border-secondary-600 rounded-md text-secondary-900 dark:text-white focus:ring-2 focus:ring-primary-500 focus:border-primary-500";

const fmt = (n) => Number(n ?? 0).toLocaleString();

function Toggle({ on, onClick, disabled, label }) {
	return (
		<button
			type="button"
			role="switch"
			aria-checked={!!on}
			aria-label={label}
			onClick={onClick}
			disabled={disabled}
			className={`relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-md border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 ${
				on ? "bg-primary-600" : "bg-secondary-300 dark:bg-secondary-600"
			}`}
		>
			<span
				className={`inline-block h-5 w-5 transform rounded-md bg-white shadow ring-0 transition duration-200 ease-in-out ${
					on ? "translate-x-5" : "translate-x-0"
				}`}
			/>
		</button>
	);
}

function UsageCard() {
	const { data, isLoading, error } = useQuery({
		queryKey: ["aiUsage"],
		queryFn: () => aiAPI.getUsage().then((res) => res.data),
		refetchInterval: 60_000,
	});
	if (isLoading) {
		return <Loader2 className="h-4 w-4 animate-spin text-secondary-400" />;
	}
	if (error) {
		return (
			<p className="text-sm text-red-600 dark:text-red-400">
				Could not load usage: {formatError(error)}
			</p>
		);
	}
	const calls = data?.last_24h ?? [];
	const byFeature = {};
	for (const t of calls) {
		const f = (byFeature[t.feature] ??= { ok: 0, failed: 0, tokens: 0 });
		f[t.status === "ok" ? "ok" : "failed"] += t.runs;
		f.tokens += t.prompt_tokens + t.completion_tokens;
	}
	return (
		<div className="space-y-3">
			{data?.budget ? (
				<ul className="space-y-2" aria-label="Tokens used today">
					{data.budget.map((b) => {
						const pct = b.limit
							? Math.min(100, Math.round((b.used / b.limit) * 100))
							: 0;
						return (
							<li key={b.feature}>
								<div className="flex justify-between text-xs text-secondary-600 dark:text-secondary-300">
									<span>{FEATURE_NAMES[b.feature] ?? b.feature}</span>
									<span>
										{fmt(b.used)} of {fmt(b.limit)} tokens
									</span>
								</div>
								<div className="mt-1 h-2 rounded bg-secondary-100 dark:bg-secondary-700">
									<div
										className={`h-2 rounded ${pct >= 100 ? "bg-red-500" : pct >= 80 ? "bg-amber-500" : "bg-primary-500"}`}
										style={{ width: `${pct}%` }}
									/>
								</div>
							</li>
						);
					})}
				</ul>
			) : (
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					Today's token count is not available.
				</p>
			)}
			<p className="text-xs text-secondary-500 dark:text-secondary-300">
				Last 24 hours:{" "}
				{Object.keys(byFeature).length === 0
					? "no AI calls."
					: Object.entries(byFeature)
							.map(
								([f, v]) =>
									`${FEATURE_NAMES[f] ?? f} ${v.ok} ok${v.failed ? `, ${v.failed} failed` : ""} (${fmt(v.tokens)} tokens)`,
							)
							.join(" · ")}
			</p>
		</div>
	);
}

const AiSettings = () => {
	const queryClient = useQueryClient();
	const [showApiKey, setShowApiKey] = useState(false);
	const [apiKeyInput, setApiKeyInput] = useState("");
	const [testResult, setTestResult] = useState(null);
	// Unsaved edits. null means "show what is saved".
	const [pendingProvider, setPendingProvider] = useState(null);
	const [baseUrlInput, setBaseUrlInput] = useState(null);
	const [modelInput, setModelInput] = useState(null);
	const [budgetInput, setBudgetInput] = useState(null);

	const { data: settings, isLoading: settingsLoading } = useQuery({
		queryKey: ["aiSettings"],
		queryFn: () => aiAPI.getSettings().then((res) => res.data),
	});

	const { data: providersData } = useQuery({
		queryKey: ["aiProviders"],
		queryFn: () => aiAPI.getProviders().then((res) => res.data),
	});

	const providers = providersData?.providers || [];

	const updateMutation = useMutation({
		mutationFn: (data) => aiAPI.updateSettings(data),
		onSuccess: (_res, data) => {
			queryClient.invalidateQueries({ queryKey: ["aiSettings"] });
			queryClient.invalidateQueries({ queryKey: ["aiStatus"] });
			setApiKeyInput("");
			if ("ai_provider" in data) setPendingProvider(null);
			if ("ai_base_url" in data) setBaseUrlInput(null);
			if ("ai_model" in data) setModelInput(null);
			if ("ai_daily_token_budget" in data) setBudgetInput(null);
		},
	});

	const testMutation = useMutation({
		mutationFn: () => aiAPI.testConnection(),
		onSuccess: (res) => {
			setTestResult({ success: true, message: res.data.message });
		},
		onError: (err) => {
			setTestResult({
				success: false,
				message: err.response?.data?.error || "Connection test failed",
			});
		},
	});

	const save = (data) => {
		setTestResult(null);
		updateMutation.mutate(data);
	};

	const providerId = pendingProvider ?? settings?.ai_provider ?? "openrouter";
	const selectedProvider = providers.find((p) => p.id === providerId);
	const selfHosted = !!selectedProvider?.needsBaseURL;
	const customModel = !!selectedProvider?.customModel;
	const keyOptional = !!selectedProvider?.keyOptional;
	const savedBaseUrl = settings?.ai_base_url ?? "";
	const baseUrl = baseUrlInput ?? savedBaseUrl;
	const modelValue = modelInput ?? settings?.ai_model ?? "";
	const budget = budgetInput ?? String(settings?.ai_daily_token_budget ?? "");
	const budgetNum = Number(budget);
	const budgetValid =
		Number.isInteger(budgetNum) &&
		budgetNum >= MIN_BUDGET &&
		budgetNum <= MAX_BUDGET;

	const handleProviderChange = (e) => {
		const id = e.target.value;
		const cfg = providers.find((p) => p.id === id);
		// A self-hosted server needs its address before it can be saved.
		if (cfg?.needsBaseURL && !savedBaseUrl) {
			setPendingProvider(id);
			setModelInput("");
			return;
		}
		setPendingProvider(null);
		setModelInput(null);
		save({ ai_provider: id, ai_model: cfg?.defaultModel || "" });
	};

	const handleSaveServer = () => {
		const data = { ai_base_url: baseUrl.trim(), ai_model: modelValue.trim() };
		if (pendingProvider) data.ai_provider = pendingProvider;
		save(data);
	};

	const handleSaveApiKey = () => {
		if (apiKeyInput.trim()) {
			save({ ai_api_key: apiKeyInput.trim() });
		}
	};

	if (settingsLoading) {
		return (
			<div className="flex items-center justify-center h-64">
				<Loader2 className="h-8 w-8 animate-spin text-primary-500" />
			</div>
		);
	}

	const keyLink = KEY_LINKS[providerId];
	const insightsOn = !!settings?.ai_insights_enabled;
	const serverDirty =
		pendingProvider ||
		baseUrl.trim() !== savedBaseUrl ||
		modelValue.trim() !== (settings?.ai_model ?? "");

	return (
		<div className="space-y-6">
			{/* Header */}
			<div className="flex items-center gap-3">
				<div className="p-2 bg-primary-100 dark:bg-primary-900/30 rounded-lg">
					<Bot className="h-6 w-6 text-primary-600 dark:text-primary-400" />
				</div>
				<div>
					<h1 className="text-xl font-semibold text-secondary-900 dark:text-white">
						AI
					</h1>
					<p className="text-sm text-secondary-500 dark:text-white">
						The AI helper in the SSH terminal, and AI notes on the security
						watchdog
					</p>
				</div>
			</div>

			{/* API Key Invalid Warning */}
			{settings?.ai_api_key_invalid && (
				<div className="bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg p-4">
					<div className="flex items-start gap-3">
						<AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400 flex-shrink-0 mt-0.5" />
						<div>
							<h3 className="font-medium text-amber-800 dark:text-amber-200">
								API Key Needs to be Re-entered
							</h3>
							<p className="text-sm text-amber-700 dark:text-amber-300 mt-1">
								Your AI API key was encrypted with a different secret and cannot
								be decrypted. This can happen if{" "}
								<code className="bg-amber-100 dark:bg-amber-900 px-1 rounded">
									SESSION_SECRET
								</code>{" "}
								was changed or not set consistently.
							</p>
							<p className="text-sm text-amber-600 dark:text-amber-400 mt-2">
								Please re-enter your API key below to restore AI functionality.
							</p>
						</div>
					</div>
				</div>
			)}

			{updateMutation.error && (
				<div
					role="alert"
					className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700 dark:border-red-800 dark:bg-red-900/20 dark:text-red-300"
				>
					<X className="mt-0.5 h-4 w-4 flex-shrink-0" />
					Could not save: {formatError(updateMutation.error)}
				</div>
			)}

			{/* Enable/Disable Toggle */}
			<div className="bg-secondary-50 dark:bg-secondary-900/50 rounded-lg p-4 border border-secondary-200 dark:border-secondary-700">
				<div className="flex items-center justify-between gap-4">
					<div>
						<h3 className="font-medium text-secondary-900 dark:text-white">
							Turn on AI
						</h3>
						<p className="text-sm text-secondary-500 dark:text-white">
							Turns on the AI helper in the SSH terminal. AI notes on security
							have their own switch below.
						</p>
					</div>
					<Toggle
						on={settings?.ai_enabled}
						label="Turn on AI"
						onClick={() => save({ ai_enabled: !settings?.ai_enabled })}
						disabled={updateMutation.isPending}
					/>
				</div>
			</div>

			{/* Provider Selection */}
			<div className="bg-white dark:bg-secondary-800 rounded-lg p-4 border border-secondary-200 dark:border-secondary-700">
				<div className="mb-4 flex flex-wrap items-center justify-between gap-2">
					<h3 className="font-medium text-secondary-900 dark:text-white">
						AI Provider Configuration
					</h3>
					{settings?.ai_configured ? (
						<span className="inline-flex items-center gap-1 text-xs text-green-600 dark:text-green-400">
							<Check className="h-3 w-3" /> Ready to use
						</span>
					) : (
						<span className="text-xs text-amber-600 dark:text-amber-400">
							Not set up yet
						</span>
					)}
				</div>

				<div className="space-y-4">
					{/* Provider Dropdown */}
					<div>
						<label
							htmlFor="ai-provider"
							className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
						>
							Provider
						</label>
						<select
							id="ai-provider"
							value={providerId}
							onChange={handleProviderChange}
							disabled={updateMutation.isPending}
							className={inputClass}
						>
							{providers.map((provider) => (
								<option key={provider.id} value={provider.id}>
									{provider.name}
								</option>
							))}
						</select>
						<p className="mt-1 text-xs text-secondary-500 dark:text-white">
							{PROVIDER_TEXT[providerId]}
						</p>
					</div>

					{/* Self-hosted server address and model name */}
					{selfHosted || customModel ? (
						<div className="space-y-3 rounded-md border border-secondary-200 p-3 dark:border-secondary-700">
							{selfHosted && (
								<div>
									<label
										htmlFor="ai-base-url"
										className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
									>
										Server address
									</label>
									<input
										id="ai-base-url"
										type="url"
										value={baseUrl}
										onChange={(e) => setBaseUrlInput(e.target.value)}
										placeholder="http://10.0.0.5:11434/v1"
										className={inputClass}
									/>
									<p className="mt-1 text-xs text-secondary-500 dark:text-white">
										The address of its OpenAI-compatible API, usually ending in
										/v1. For Ollama that is http://your-server:11434/v1.
									</p>
								</div>
							)}
							{customModel && (
								<div>
									<label
										htmlFor="ai-model-name"
										className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
									>
										Model name
									</label>
									<input
										id="ai-model-name"
										type="text"
										value={modelValue}
										onChange={(e) => setModelInput(e.target.value)}
										placeholder="llama3.1:8b"
										className={inputClass}
									/>
									<p className="mt-1 text-xs text-secondary-500 dark:text-white">
										Exactly as your server names it.
									</p>
								</div>
							)}
							<div className="flex items-center gap-2">
								<button
									type="button"
									onClick={handleSaveServer}
									disabled={
										!serverDirty ||
										(selfHosted && !baseUrl.trim()) ||
										updateMutation.isPending
									}
									className="px-4 py-2 bg-primary-600 text-white rounded-md hover:bg-primary-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
								>
									{updateMutation.isPending ? (
										<Loader2 className="h-4 w-4 animate-spin" />
									) : (
										<Check className="h-4 w-4" />
									)}
									Save
								</button>
								{pendingProvider && (
									<button
										type="button"
										onClick={() => {
											setPendingProvider(null);
											setBaseUrlInput(null);
											setModelInput(null);
										}}
										className="px-4 py-2 text-sm text-secondary-600 hover:underline dark:text-secondary-300"
									>
										Cancel
									</button>
								)}
							</div>
						</div>
					) : (
						<div>
							<label
								htmlFor="ai-model"
								className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
							>
								Model
							</label>
							<select
								id="ai-model"
								value={
									settings?.ai_model || selectedProvider?.defaultModel || ""
								}
								onChange={(e) => save({ ai_model: e.target.value })}
								disabled={updateMutation.isPending}
								className={inputClass}
							>
								{settings?.ai_model &&
									!selectedProvider?.models.some(
										(model) => model.id === settings.ai_model,
									) && (
										<option value={settings.ai_model}>
											{settings.ai_model}
										</option>
									)}
								{selectedProvider?.models.map((model) => (
									<option key={model.id} value={model.id}>
										{model.name}
									</option>
								))}
							</select>
						</div>
					)}

					{/* API Key Input */}
					<div>
						<label
							htmlFor="ai-api-key"
							className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
						>
							API Key{keyOptional && " (optional)"}
						</label>
						<div className="flex gap-2">
							<div className="relative flex-1">
								<input
									id="ai-api-key"
									type={showApiKey ? "text" : "password"}
									value={apiKeyInput}
									onChange={(e) => setApiKeyInput(e.target.value)}
									placeholder={
										settings?.ai_api_key_set
											? "••••••••••••••••"
											: keyOptional
												? "Only if your server asks for one"
												: "Enter your API key"
									}
									className={`${inputClass} pr-10`}
								/>
								<button
									type="button"
									onClick={() => setShowApiKey(!showApiKey)}
									aria-label={showApiKey ? "Hide API key" : "Show API key"}
									className="absolute right-2 top-1/2 -translate-y-1/2 text-secondary-400 hover:text-secondary-600 dark:hover:text-secondary-300"
								>
									{showApiKey ? (
										<EyeOff className="h-4 w-4" />
									) : (
										<Eye className="h-4 w-4" />
									)}
								</button>
							</div>
							<button
								type="button"
								onClick={handleSaveApiKey}
								disabled={
									!apiKeyInput.trim() ||
									updateMutation.isPending ||
									!!pendingProvider
								}
								className="px-4 py-2 bg-primary-600 text-white rounded-md hover:bg-primary-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
							>
								{updateMutation.isPending ? (
									<Loader2 className="h-4 w-4 animate-spin" />
								) : (
									<Check className="h-4 w-4" />
								)}
								Save
							</button>
							{keyOptional &&
								(settings?.ai_api_key_set || settings?.ai_api_key_invalid) && (
									<button
										type="button"
										onClick={() => save({ ai_api_key_clear: true })}
										disabled={updateMutation.isPending}
										className="px-3 py-2 border border-secondary-300 dark:border-secondary-600 text-secondary-700 dark:text-secondary-200 rounded-md hover:bg-secondary-50 dark:hover:bg-secondary-700 disabled:opacity-50 flex items-center gap-1"
										title="Remove the saved key"
									>
										<Trash2 className="h-4 w-4" />
										Remove
									</button>
								)}
						</div>
						{settings?.ai_api_key_set && !settings?.ai_api_key_invalid && (
							<p className="mt-1 text-xs text-green-600 dark:text-green-400">
								API key is configured
							</p>
						)}
						{settings?.ai_api_key_invalid && (
							<p className="mt-1 text-xs text-amber-600 dark:text-amber-400">
								API key needs to be re-entered (encryption key changed)
							</p>
						)}
						{keyLink && (
							<p className="mt-1 text-xs text-secondary-500 dark:text-white">
								Get your API key from:{" "}
								<a
									href={keyLink[0]}
									target="_blank"
									rel="noopener noreferrer"
									className="text-primary-600 hover:underline"
								>
									{keyLink[1]}
								</a>
							</p>
						)}
					</div>

					{/* Test Connection */}
					<div className="pt-2 border-t border-secondary-200 dark:border-secondary-700">
						<button
							type="button"
							onClick={() => {
								setTestResult(null);
								testMutation.mutate();
							}}
							disabled={!settings?.ai_configured || testMutation.isPending}
							className="px-4 py-2 bg-secondary-100 dark:bg-secondary-700 text-secondary-700 dark:text-secondary-200 rounded-md hover:bg-secondary-200 dark:hover:bg-secondary-600 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
						>
							{testMutation.isPending ? (
								<Loader2 className="h-4 w-4 animate-spin" />
							) : (
								<RefreshCw className="h-4 w-4" />
							)}
							Test Connection
						</button>
						{testResult && (
							<div
								className={`mt-2 p-2 rounded-md text-sm ${
									testResult.success
										? "bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-400"
										: "bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-400"
								}`}
							>
								{testResult.success ? (
									<Check className="h-4 w-4 inline mr-1" />
								) : (
									<X className="h-4 w-4 inline mr-1" />
								)}
								{testResult.message}
							</div>
						)}
					</div>
				</div>
			</div>

			{/* AI Insights */}
			<div className="bg-white dark:bg-secondary-800 rounded-lg p-4 border border-secondary-200 dark:border-secondary-700">
				<div className="flex items-center justify-between gap-4">
					<div>
						<h3 className="flex items-center gap-2 font-medium text-secondary-900 dark:text-white">
							<ShieldCheck className="h-4 w-4" />
							AI notes on security
						</h3>
						<p className="text-sm text-secondary-500 dark:text-white">
							The AI reads what the security watchdog found and writes short
							notes. It only reads; it never changes anything on a host.
						</p>
					</div>
					<Toggle
						on={insightsOn}
						label="AI notes on security"
						onClick={() => save({ ai_insights_enabled: !insightsOn })}
						disabled={updateMutation.isPending}
					/>
				</div>

				<div className="mt-3 rounded-md bg-secondary-50 p-3 text-xs text-secondary-600 dark:bg-secondary-900/50 dark:text-secondary-300">
					Host names, IP addresses and user names are swapped for labels like
					host_01 before anything goes to the AI, and swapped back in its reply.
					AI notes can be wrong and are always marked as written by AI.
					{insightsOn && !settings?.ai_enabled && (
						<span className="mt-1 block text-amber-600 dark:text-amber-400">
							Also switch on "Turn on AI" above, or nothing runs.
						</span>
					)}
					{insightsOn && !settings?.ai_configured && (
						<span className="mt-1 block text-amber-600 dark:text-amber-400">
							Finish setting up the provider above, or nothing runs.
						</span>
					)}
				</div>

				<ul className="mt-4 space-y-3">
					{INSIGHT_FEATURES.map((f) => (
						<li key={f.key} className="flex items-start justify-between gap-4">
							<div>
								<p className="text-sm font-medium text-secondary-900 dark:text-white">
									{f.label}
								</p>
								<p className="text-xs text-secondary-500 dark:text-secondary-300">
									{f.text}
								</p>
							</div>
							<Toggle
								on={settings?.[f.key]}
								label={f.label}
								onClick={() => save({ [f.key]: !settings?.[f.key] })}
								disabled={updateMutation.isPending || !insightsOn}
							/>
						</li>
					))}
				</ul>

				<div className="mt-4 border-t border-secondary-200 pt-4 dark:border-secondary-700">
					<label
						htmlFor="ai-budget"
						className="block text-sm font-medium text-secondary-700 dark:text-white mb-1"
					>
						Daily token limit
					</label>
					<div className="flex gap-2">
						<input
							id="ai-budget"
							type="number"
							min={MIN_BUDGET}
							max={MAX_BUDGET}
							step={1000}
							value={budget}
							onChange={(e) => setBudgetInput(e.target.value)}
							className={`${inputClass} max-w-xs`}
						/>
						<button
							type="button"
							onClick={() => save({ ai_daily_token_budget: budgetNum })}
							disabled={
								budgetInput === null || !budgetValid || updateMutation.isPending
							}
							className="px-4 py-2 bg-primary-600 text-white rounded-md hover:bg-primary-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-2"
						>
							<Check className="h-4 w-4" />
							Save
						</button>
					</div>
					<p
						className={`mt-1 text-xs ${budgetInput !== null && !budgetValid ? "text-red-600 dark:text-red-400" : "text-secondary-500 dark:text-white"}`}
					>
						Between {fmt(MIN_BUDGET)} and {fmt(MAX_BUDGET)}. Shared between the
						AI notes above that are turned on. Turning on more notes gives each
						one a smaller share. When a note's share runs out it waits until
						tomorrow (UTC). Caps what a paid provider can cost you.
					</p>
				</div>

				<div className="mt-4 border-t border-secondary-200 pt-4 dark:border-secondary-700">
					<h4 className="mb-2 flex items-center gap-2 text-sm font-medium text-secondary-900 dark:text-white">
						<Sparkles className="h-4 w-4" />
						Use today
					</h4>
					<UsageCard />
				</div>
			</div>

			<CommandPolicyCard />

			{/* Features Info */}
			<div className="bg-gradient-to-r from-primary-50 to-purple-50 dark:from-primary-900/20 dark:to-purple-900/20 rounded-lg p-4 border border-primary-200 dark:border-primary-800">
				<div className="flex items-start gap-3">
					<Sparkles className="h-5 w-5 text-primary-600 dark:text-primary-400 mt-0.5" />
					<div>
						<h3 className="font-medium text-secondary-900 dark:text-white mb-2">
							AI Terminal Features
						</h3>
						<ul className="text-sm text-secondary-600 dark:text-white space-y-1">
							<li className="flex items-center gap-2">
								<Check className="h-4 w-4 text-green-500" />
								<span>
									<strong>AI Assistant Panel</strong> - Ask questions about
									terminal output and get help
								</span>
							</li>
							<li className="flex items-center gap-2">
								<Check className="h-4 w-4 text-green-500" />
								<span>
									<strong>Command Completion</strong> - Get AI-powered command
									suggestions as you type
								</span>
							</li>
							<li className="flex items-center gap-2">
								<Check className="h-4 w-4 text-green-500" />
								<span>
									<strong>Error Diagnosis</strong> - Let AI explain errors and
									suggest solutions
								</span>
							</li>
							<li className="flex items-center gap-2">
								<Check className="h-4 w-4 text-green-500" />
								<span>
									<strong>Context Aware</strong> - AI uses terminal history for
									better suggestions
								</span>
							</li>
						</ul>
					</div>
				</div>
			</div>
		</div>
	);
};

export default AiSettings;
