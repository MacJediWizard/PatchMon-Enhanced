import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Pencil, Play, Search } from "lucide-react";
import { useContext, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { AuthContext } from "../../contexts/AuthContext";
import {
	dashboardAPI,
	formatError,
	formatRelativeTime,
	hostGroupsAPI,
	securityAPI,
} from "../../utils/api";
import { PATCH_TIERS } from "./PatchPriorityCard";
import { TONE_CLASSES } from "./securityLabels";
import { Badge, Card } from "./ui";

// Ask a security question. The AI, when it is on, only picks one of
// PatchMon's saved queries and fills in its options; nothing runs until the
// person presses Run, and the results never go back to the AI. The picker
// works with no AI at all.

export const askCatalogueKey = ["security-ask-catalogue"];

export const ASK_COPY = {
	title: "Ask about your hosts' security",
	placeholder: "e.g. Which hosts have SSH open on a non-loopback address?",
	explain:
		"The AI only picks one of PatchMon's saved queries and fills in its options. PatchMon runs it with your permissions, and the AI never sees the answers.",
	aiPicked: "AI picked:",
	yourQuery: "Your query:",
	chipTip:
		"This is the query the AI chose. Check it, change it if needed, then press Run.",
	notMapped:
		"PatchMon could not map this question to a saved query. Pick one below.",
	budget: "Today's AI budget is used up. Pick a query below; it still works.",
	unavailable:
		"The AI could not be reached. Pick a query below; it still works.",
	rateLimited:
		"Too many questions in a row. Wait a minute or pick a query below.",
	aiOff: "Plain-English questions are off. Pick a query below.",
	notFound: "That host or group is not available to you.",
	runFailed: "This query could not be run.",
	timeout:
		"This query took too long. Narrow it to one host or a shorter time range.",
	incomplete:
		"PatchMon stopped reading after its safety limit, so some matches may be missing. Narrow to one host or a shorter time range.",
	emptyIncomplete:
		"No matches in the rows PatchMon read, but it stopped at its safety limit. Narrow to one host or a shorter time range.",
};

const REASON_COPY = {
	not_mapped: ASK_COPY.notMapped,
	budget: ASK_COPY.budget,
	unavailable: ASK_COPY.unavailable,
};

const SEVERITY_TONE = { critical: "bad", warning: "warn", info: "info" };

// Early feedback only; the server checks every value again.
const PATTERNS = {
	package: "[A-Za-z0-9][A-Za-z0-9.+_\\-]{0,99}\\*?",
	program: "[A-Za-z0-9][A-Za-z0-9._+\\-]{0,63}",
	path: "\\/[A-Za-z0-9._@+\\/\\-]{0,254}\\*?",
	address: "[0-9A-Fa-f:.]+(\\/[0-9]{1,3})?",
};

const hostLink = (id, eventId) =>
	`/hosts/${id}?tab=security${eventId ? `&event=${encodeURIComponent(eventId)}` : ""}`;

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

export const unusedMentionText = (names) =>
	`Your question mentioned ${names.join(", ")}, but this query is not limited to it.`;

// noDataText names what is missing: with a check, recent data from that
// check (it can be off, failing, or not reported yet); otherwise any recent
// report.
const noDataText = (res) =>
	res.check
		? "no recent data from this check (it is off, failing, or has not reported yet)"
		: "no recent data";

export function emptyText(res) {
	if (res.incomplete) return ASK_COPY.emptyIncomplete;
	const base = `No matches on the ${plural(res.hosts_checked, "host", "hosts")} checked.`;
	if (res.hosts_without_data > 0) {
		const n = res.hosts_without_data;
		return `${base} ${plural(n, "host has", "hosts have")} ${noDataText(res)}, so ${n === 1 ? "it was" : "they were"} not checked.`;
	}
	return base;
}

function defaults(query) {
	const out = {};
	for (const p of query?.params ?? []) {
		if (p.default !== undefined && p.default !== null) out[p.name] = p.default;
	}
	return out;
}

// toParams turns form values into the run body. The Host tab pins the host.
function toParams(query, values, hostId) {
	const out = {};
	for (const p of query.params) {
		if (hostId && (p.kind === "host" || p.kind === "group")) continue;
		const v = values[p.name];
		if (p.kind === "bool") {
			if (v === true) out[p.name] = true;
			continue;
		}
		if (v === undefined || v === null || v === "") continue;
		out[p.name] = p.kind === "int" || p.kind === "port" ? Number(v) : v;
	}
	if (hostId) out.host = hostId;
	return out;
}

function runErrorText(err, query) {
	const status = err?.response?.status;
	const data = err?.response?.data ?? {};
	if (status === 400 && data.reason) {
		const label =
			query?.params.find((p) => p.name === data.param)?.label ?? data.param;
		return label ? `${label}: ${data.reason}` : data.reason;
	}
	if (status === 404) return ASK_COPY.notFound;
	if (status === 504) return ASK_COPY.timeout;
	if (status === 400 || status === 429) return formatError(err);
	return ASK_COPY.runFailed;
}

function ParamField({ param, value, onChange, hosts, groups }) {
	const id = `ask-param-${param.name}`;
	const label = (
		<label
			htmlFor={id}
			className="block text-xs font-medium text-secondary-700 dark:text-secondary-200"
		>
			{param.label}
			{param.required ? " *" : ""}
		</label>
	);
	const cls =
		"mt-1 w-full rounded-md border border-secondary-300 bg-white px-2 py-1 text-sm text-secondary-900 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white";
	if (param.kind === "bool") {
		return (
			<label className="flex items-center gap-2 text-sm text-secondary-700 dark:text-secondary-200">
				<input
					id={id}
					type="checkbox"
					checked={value === true}
					onChange={(e) => onChange(e.target.checked)}
				/>
				{param.label}
			</label>
		);
	}
	let input;
	if (param.kind === "enum") {
		input = (
			<select
				id={id}
				className={cls}
				required={param.required}
				value={value ?? ""}
				onChange={(e) => onChange(e.target.value)}
			>
				{param.default === undefined &&
					(param.required ? (
						<option value="" disabled>
							Choose…
						</option>
					) : (
						<option value="">Any</option>
					))}
				{(param.values ?? []).map((v) => (
					<option key={v} value={v}>
						{v.replaceAll("_", " ")}
					</option>
				))}
			</select>
		);
	} else if (param.kind === "host" || param.kind === "group") {
		const list = param.kind === "host" ? hosts : groups;
		input = (
			<select
				id={id}
				className={cls}
				required={param.required}
				value={value ?? ""}
				onChange={(e) => onChange(e.target.value)}
			>
				<option value="" disabled={param.required}>
					{param.required
						? `Choose a ${param.kind}…`
						: param.kind === "host"
							? "All hosts"
							: "No group"}
				</option>
				{list.map((o) => (
					<option key={o.id} value={o.id}>
						{o.friendly_name || o.hostname || o.name || o.id}
					</option>
				))}
			</select>
		);
	} else if (param.kind === "int" || param.kind === "port") {
		input = (
			<input
				id={id}
				type="number"
				className={cls}
				min={param.min || (param.kind === "port" ? 1 : undefined)}
				max={param.max || (param.kind === "port" ? 65535 : undefined)}
				required={param.required}
				value={value ?? ""}
				onChange={(e) => onChange(e.target.value)}
			/>
		);
	} else {
		input = (
			<input
				id={id}
				type="text"
				className={cls}
				pattern={PATTERNS[param.kind]}
				required={param.required}
				value={value ?? ""}
				onChange={(e) => onChange(e.target.value)}
			/>
		);
	}
	return (
		<div>
			{label}
			{input}
		</div>
	);
}

function Cell({ col, row }) {
	const v = row[col.key];
	switch (col.kind) {
		case "host":
			return row.host_id ? (
				<Link
					to={hostLink(row.host_id)}
					className="text-primary-600 hover:underline dark:text-primary-400"
				>
					{v || row.host_id}
				</Link>
			) : (
				(v ?? "")
			);
		case "time":
			return v ? formatRelativeTime(v) : "";
		case "severity":
			return v ? <Badge tone={SEVERITY_TONE[v] ?? "muted"}>{v}</Badge> : "";
		case "tier": {
			const t = PATCH_TIERS[v];
			return v ? (
				<Badge tone={t?.tone ?? "muted"} title={t?.label}>
					{t?.label ?? v}
				</Badge>
			) : (
				""
			);
		}
		case "bool":
			return v ? "Yes" : "No";
		case "list":
			return Array.isArray(v) ? v.join(", ") : (v ?? "");
		case "link": {
			if (!v || !row.host_id) return "";
			const host = row.host || row.host_id;
			const isEvent = col.key === "event_id";
			return (
				<Link
					to={hostLink(row.host_id, isEvent ? v : undefined)}
					aria-label={
						isEvent
							? `Open alert on ${host}`
							: `Open the Security tab of ${host}`
					}
					className="text-primary-600 hover:underline dark:text-primary-400"
				>
					Open
				</Link>
			);
		}
		default:
			return v === undefined || v === null ? "" : String(v);
	}
}

export function AskResults({ result }) {
	const rows = result.rows ?? [];
	const muted = "text-xs text-secondary-500 dark:text-secondary-400";
	return (
		<div className="mt-4 space-y-2" aria-live="polite">
			<h5 className="text-sm font-medium text-secondary-900 dark:text-white">
				Results for: {result.words}
			</h5>
			{rows.length === 0 ? (
				<p className="text-sm text-secondary-700 dark:text-secondary-200">
					{emptyText(result)}
				</p>
			) : (
				<div className="overflow-x-auto">
					<table className="min-w-full divide-y divide-secondary-200 text-sm dark:divide-secondary-600">
						<thead>
							<tr>
								{result.columns.map((c) => (
									<th
										key={c.key}
										scope="col"
										className="px-2 py-1 text-left text-xs font-medium text-secondary-500 dark:text-secondary-300"
									>
										{c.label}
									</th>
								))}
							</tr>
						</thead>
						<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
							{rows.map((row, i) => (
								// Rows have no single id; the order is the server's.
								// biome-ignore lint/suspicious/noArrayIndexKey: rows are fixed once shown
								<tr key={i}>
									{result.columns.map((c) => (
										<td
											key={c.key}
											className="px-2 py-1 text-secondary-800 dark:text-secondary-100"
										>
											<Cell col={c} row={row} />
										</td>
									))}
								</tr>
							))}
						</tbody>
					</table>
				</div>
			)}
			{result.note && <p className={muted}>{result.note}</p>}
			<div className={`${muted} space-y-1`}>
				{rows.length > 0 && (
					<p>
						{rows.length === 1 ? "1 row" : `${rows.length} rows`}
						{result.truncated &&
							`. Showing the first ${result.limit}. Narrow the question to see the rest.`}
					</p>
				)}
				<p>
					Checked {result.hosts_checked} of{" "}
					{plural(result.hosts_in_scope, "host", "hosts")}
					{result.hosts_without_data > 0
						? `; ${result.hosts_without_data} ${result.hosts_without_data === 1 ? "has" : "have"} ${noDataText(result)}.`
						: "."}
				</p>
				{result.incomplete && rows.length > 0 && <p>{ASK_COPY.incomplete}</p>}
			</div>
		</div>
	);
}

export default function SecurityAsk({ hostId, compact = false }) {
	const queryClient = useQueryClient();
	const auth = useContext(AuthContext);
	const canManageSettings = !!auth?.canManageSettings?.();

	const [question, setQuestion] = useState("");
	const [interp, setInterp] = useState(null);
	const [message, setMessage] = useState("");
	const [pickerOpen, setPickerOpen] = useState(false);
	const [queryId, setQueryId] = useState("");
	const [values, setValues] = useState({});
	const [edited, setEdited] = useState(false);
	const [result, setResult] = useState(null);

	const catalogue = useQuery({
		queryKey: askCatalogueKey,
		queryFn: () => securityAPI.askCatalogue().then((res) => res.data),
		staleTime: Number.POSITIVE_INFINITY,
	});
	const queries = catalogue.data?.queries ?? [];
	const aiAvailable = !!catalogue.data?.ai_available;
	const query = queries.find((q) => q.id === queryId);
	const showForm = !aiAvailable || pickerOpen || !!message;

	const needLists = !hostId && showForm && !!catalogue.data;
	const { data: hosts = [] } = useQuery({
		queryKey: ["hostOptions", "security-ask"],
		queryFn: () =>
			dashboardAPI.getHostOptions({ limit: 5000 }).then((res) => res.data),
		enabled: needLists,
		staleTime: 5 * 60 * 1000,
	});
	const { data: groups = [] } = useQuery({
		queryKey: ["host-groups"],
		queryFn: () => hostGroupsAPI.list().then((res) => res.data ?? []),
		enabled: needLists,
	});

	const grouped = useMemo(() => {
		const out = new Map();
		for (const q of queries) {
			if (!out.has(q.group)) out.set(q.group, []);
			out.get(q.group).push(q);
		}
		return [...out.entries()];
	}, [queries]);

	const interpret = useMutation({
		mutationFn: () =>
			securityAPI.askInterpret(question.trim(), hostId).then((r) => r.data),
		onMutate: () => {
			setMessage("");
			setResult(null);
			run.reset();
		},
		onSuccess: (data) => {
			if (data.mapped) {
				setInterp(data.query);
				setQueryId(data.query.query_id);
				setValues({ ...data.query.params });
				setEdited(false);
				setPickerOpen(false);
				return;
			}
			setInterp(null);
			setMessage(REASON_COPY[data.reason] ?? ASK_COPY.notMapped);
			setPickerOpen(true);
		},
		onError: (err) => {
			const status = err?.response?.status;
			setInterp(null);
			setPickerOpen(true);
			if (status === 409 || status === 403) {
				queryClient.invalidateQueries({ queryKey: askCatalogueKey });
				return;
			}
			if (status === 429) setMessage(ASK_COPY.rateLimited);
			else if (status === 404) setMessage(ASK_COPY.notFound);
			else if (status === 400) setMessage(formatError(err));
			else setMessage(ASK_COPY.unavailable);
		},
	});

	const run = useMutation({
		mutationFn: () =>
			securityAPI
				.askRun({ query_id: query.id, params: toParams(query, values, hostId) })
				.then((r) => r.data),
		onMutate: () => setResult(null),
		onSuccess: (data) => setResult(data),
	});

	const pick = (id) => {
		const q = queries.find((x) => x.id === id);
		setQueryId(id);
		setValues(defaults(q));
		setEdited(true);
		setResult(null);
		run.reset();
	};

	const setValue = (name, v) => {
		setValues((prev) => ({ ...prev, [name]: v }));
		setEdited(true);
		// The last result no longer matches the form; it goes until Run.
		setResult(null);
	};

	if (catalogue.isLoading) {
		return (
			<Card title={ASK_COPY.title}>
				<p className="flex items-center gap-2 text-sm text-secondary-500 dark:text-secondary-300">
					<Loader2 className="h-4 w-4 animate-spin" />
					Loading saved queries…
				</p>
			</Card>
		);
	}
	if (catalogue.error || !catalogue.data) {
		return (
			<Card title={ASK_COPY.title}>
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					Saved queries could not be loaded
					{catalogue.error ? `: ${formatError(catalogue.error)}` : "."}
				</p>
			</Card>
		);
	}

	const chipWords = edited && result ? result.words : interp?.words;
	const showChip = interp && queryId && (!edited || result);
	const fields = (query?.params ?? []).filter(
		(p) => !(hostId && (p.kind === "host" || p.kind === "group")),
	);

	return (
		<Card title={compact ? undefined : ASK_COPY.title}>
			{compact && (
				<h4 className="mb-3 text-base font-medium text-secondary-900 dark:text-white">
					{ASK_COPY.title}
				</h4>
			)}
			{aiAvailable ? (
				<form
					className="space-y-2"
					onSubmit={(e) => {
						e.preventDefault();
						if (question.trim()) interpret.mutate();
					}}
				>
					<div className="flex flex-col gap-2 sm:flex-row">
						<input
							type="text"
							aria-label={ASK_COPY.title}
							maxLength={300}
							placeholder={ASK_COPY.placeholder}
							value={question}
							onChange={(e) => setQuestion(e.target.value)}
							className="flex-1 rounded-md border border-secondary-300 bg-white px-3 py-2 text-sm text-secondary-900 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white"
						/>
						<button
							type="submit"
							className="btn-outline inline-flex items-center justify-center gap-1 text-sm"
							disabled={!question.trim() || interpret.isPending}
						>
							{interpret.isPending ? (
								<Loader2 className="h-4 w-4 animate-spin" />
							) : (
								<Search className="h-4 w-4" />
							)}
							Interpret
						</button>
					</div>
					<p className="text-xs text-secondary-500 dark:text-secondary-400">
						{ASK_COPY.explain}
					</p>
					{!showForm && (
						<button
							type="button"
							className="text-xs text-primary-600 hover:underline dark:text-primary-400"
							onClick={() => setPickerOpen(true)}
						>
							Pick a query instead
						</button>
					)}
				</form>
			) : (
				<p className="text-xs text-secondary-500 dark:text-secondary-400">
					{ASK_COPY.aiOff}
					{canManageSettings && (
						<>
							{" "}
							<Link
								to="/settings/ai-terminal"
								className="text-primary-600 hover:underline dark:text-primary-400"
							>
								Settings &gt; AI
							</Link>
						</>
					)}
				</p>
			)}

			{message && (
				<p
					className={`mt-3 rounded-md border p-2 text-sm ${TONE_CLASSES.info}`}
					role="status"
				>
					{message}
				</p>
			)}

			{showChip && (
				<div className="mt-3 space-y-1">
					<div
						className="inline-flex flex-wrap items-center gap-2 rounded-md border border-secondary-300 px-3 py-1 text-sm dark:border-secondary-600"
						title={ASK_COPY.chipTip}
						data-testid="ask-chip"
					>
						<span className="font-medium text-secondary-700 dark:text-secondary-200">
							{edited ? ASK_COPY.yourQuery : ASK_COPY.aiPicked}
						</span>
						<em className="text-secondary-900 dark:text-white">{chipWords}</em>
						<button
							type="button"
							aria-label="Change the query"
							className="text-secondary-500 hover:text-secondary-800 dark:text-secondary-300"
							onClick={() => setPickerOpen(true)}
						>
							<Pencil className="h-3 w-3" />
						</button>
					</div>
					{!edited && interp.unused_mentions?.length > 0 && (
						<p className={`rounded-md border p-2 text-xs ${TONE_CLASSES.warn}`}>
							{unusedMentionText(interp.unused_mentions)}
						</p>
					)}
				</div>
			)}

			<form
				className="mt-3 space-y-3"
				onSubmit={(e) => {
					e.preventDefault();
					// Browsers stop an invalid form before submit; this also
					// covers a submit that skipped validation.
					if (!e.currentTarget.checkValidity()) {
						e.currentTarget.reportValidity();
						return;
					}
					if (query) run.mutate();
				}}
			>
				{showForm && (
					<>
						<div>
							<label
								htmlFor="ask-query"
								className="block text-xs font-medium text-secondary-700 dark:text-secondary-200"
							>
								Saved query
							</label>
							<select
								id="ask-query"
								className="mt-1 w-full rounded-md border border-secondary-300 bg-white px-2 py-1 text-sm text-secondary-900 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white"
								value={queryId}
								onChange={(e) => pick(e.target.value)}
							>
								<option value="">Pick a query…</option>
								{grouped.map(([group, qs]) => (
									<optgroup key={group} label={group}>
										{qs.map((q) => (
											<option key={q.id} value={q.id}>
												{q.title}
											</option>
										))}
									</optgroup>
								))}
							</select>
						</div>
						{fields.length > 0 && (
							<div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
								{fields.map((p) => (
									<ParamField
										key={p.name}
										param={p}
										value={values[p.name]}
										onChange={(v) => setValue(p.name, v)}
										hosts={hosts}
										groups={groups}
									/>
								))}
							</div>
						)}
					</>
				)}
				{query && (
					<button
						type="submit"
						className="btn-primary inline-flex items-center gap-1 text-sm"
						disabled={run.isPending}
					>
						{run.isPending ? (
							<Loader2 className="h-4 w-4 animate-spin" />
						) : (
							<Play className="h-4 w-4" />
						)}
						Run
					</button>
				)}
			</form>

			{run.error && (
				<p
					className={`mt-3 rounded-md border p-2 text-sm ${TONE_CLASSES.bad}`}
					role="alert"
				>
					{runErrorText(run.error, query)}
				</p>
			)}
			{result && <AskResults result={result} />}
		</Card>
	);
}
