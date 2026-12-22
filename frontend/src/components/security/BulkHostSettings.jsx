import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, RefreshCw, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useToast } from "../../contexts/ToastContext";
import { formatError, formatRelativeTime, securityAPI } from "../../utils/api";
import { COLLECTORS, TONE_CLASSES } from "./securityLabels";
import {
	checkInterval,
	intervalText,
	MAX_INTERVAL_S,
	MIN_INTERVAL_S,
} from "./tuning";
import { Badge, Card, Switch } from "./ui";

export const hostSettingsKey = ["security-host-settings"];

// Checks that need the audit rules (Linux) or auditd (FreeBSD) to report.
const AUDIT_CHECKS = new Set(["privesc", "file_access", "tmp_exec"]);

const STATE_FILTERS = [
	{ value: "", label: "All hosts" },
	{ value: "on", label: "Watchdog on" },
	{ value: "off", label: "Watchdog off" },
];

const inputClass =
	"rounded-lg border border-secondary-300 bg-white py-2 text-sm text-secondary-900 focus:border-primary-500 focus:ring-2 focus:ring-primary-500 dark:border-secondary-600 dark:bg-secondary-800 dark:text-white";

const labelFor = (name) =>
	COLLECTORS.find((c) => c.name === name)?.label ?? name;

// filterSettingsHosts is the hosts matching the on/off filter and the text.
export function filterSettingsHosts(hosts, { state, text }) {
	const q = text.trim().toLowerCase();
	return hosts.filter((h) => {
		if (state === "on" && !h.enabled) return false;
		if (state === "off" && h.enabled) return false;
		if (!q) return true;
		return [h.name, h.host_id, h.os_type]
			.filter(Boolean)
			.some((v) => v.toLowerCase().includes(q));
	});
}

// recommendedPatch turns every recommended check on and leaves the rest.
export const recommendedPatch = (recommended) =>
	Object.fromEntries(recommended.map((n) => [n, true]));

// updateText says what a bulk change did, for the toast.
export function updateText({ updated = [], skipped = [] }) {
	const n = updated.length;
	let msg = `Updated ${n} ${n === 1 ? "host" : "hosts"}.`;
	if (skipped.length > 0) {
		msg += ` ${skipped.length} no longer exist and were skipped.`;
	}
	return `${msg} Agents pick the change up with their next report.`;
}

function SelectAll({ ids, selected, onSelectAll }) {
	const ref = useRef(null);
	const picked = ids.filter((id) => selected.has(id)).length;
	const all = ids.length > 0 && picked === ids.length;
	useEffect(() => {
		if (ref.current) ref.current.indeterminate = picked > 0 && !all;
	}, [picked, all]);
	return (
		<input
			ref={ref}
			type="checkbox"
			className="h-4 w-4 rounded border-secondary-300"
			aria-label="Select all hosts shown"
			checked={all}
			disabled={ids.length === 0}
			onChange={() => onSelectAll(ids, !all)}
		/>
	);
}

// ChecksPanel picks, for each check, turn on, turn off or leave as is.
function ChecksPanel({ available, recommended, busy, onApply, onClose }) {
	const [picks, setPicks] = useState({});
	const set = (name, v) =>
		setPicks((p) => {
			const next = { ...p };
			if (v === undefined) delete next[name];
			else next[name] = v;
			return next;
		});
	const chosen = Object.keys(picks).length;
	const options = [
		{ v: true, label: "On" },
		{ v: false, label: "Off" },
		{ v: undefined, label: "Leave" },
	];
	return (
		<div className="mt-3 rounded-md border border-secondary-200 p-3 dark:border-secondary-600">
			<p className="mb-2 text-sm text-secondary-700 dark:text-secondary-200">
				Pick what to do with each check on the selected hosts. Checks left as
				they are keep each host's own setting.
			</p>
			<ul className="grid gap-2 sm:grid-cols-2" aria-label="Checks to change">
				{available.map((name) => (
					<li key={name} className="flex items-center justify-between gap-2">
						<span className="text-sm text-secondary-900 dark:text-white">
							{labelFor(name)}
							{recommended.includes(name) && (
								<span className="ml-1 text-xs text-secondary-500 dark:text-secondary-400">
									(recommended)
								</span>
							)}
						</span>
						<fieldset className="inline-flex shrink-0 rounded-md border border-secondary-300 dark:border-secondary-600">
							<legend className="sr-only">{labelFor(name)}</legend>
							{options.map((o) => {
								const on = picks[name] === o.v;
								return (
									<button
										key={o.label}
										type="button"
										aria-pressed={on}
										onClick={() => set(name, o.v)}
										className={`px-2 py-0.5 text-xs first:rounded-l-md last:rounded-r-md ${
											on
												? "bg-primary-600 text-white"
												: "text-secondary-700 hover:bg-secondary-50 dark:text-secondary-200 dark:hover:bg-secondary-700"
										}`}
									>
										{o.label}
									</button>
								);
							})}
						</fieldset>
					</li>
				))}
			</ul>
			<p className="mt-2 text-xs text-secondary-500 dark:text-secondary-400">
				Admin command use, file access and programs run from temp folders need
				the audit rules. Set those up on each host's Security tab.
			</p>
			<div className="mt-3 flex gap-2">
				<button
					type="button"
					className="btn-primary text-sm"
					disabled={chosen === 0 || busy}
					onClick={() => onApply(picks)}
				>
					{busy
						? "Saving…"
						: `Apply ${chosen} ${chosen === 1 ? "change" : "changes"}`}
				</button>
				<button type="button" className="btn-outline text-sm" onClick={onClose}>
					Cancel
				</button>
			</div>
		</div>
	);
}

// IntervalPanel sets how often the selected hosts report: the global
// default or one value for all of them.
function IntervalPanel({ globalInterval, busy, onApply, onClose }) {
	const [mode, setMode] = useState("global");
	const [text, setText] = useState(String(globalInterval || 300));
	const custom = mode === "custom";
	const check = custom ? checkInterval(text) : { value: null };
	return (
		<form
			className="mt-3 space-y-2 rounded-md border border-secondary-200 p-3 dark:border-secondary-600"
			onSubmit={(e) => {
				e.preventDefault();
				if (!check.error) onApply(check.value);
			}}
		>
			<label className="flex items-center gap-2 text-sm text-secondary-900 dark:text-white">
				<input
					type="radio"
					name="bulk-interval-mode"
					checked={!custom}
					onChange={() => setMode("global")}
				/>
				Use the global default
				{globalInterval ? ` (every ${intervalText(globalInterval)})` : ""}
			</label>
			<label className="flex flex-wrap items-center gap-2 text-sm text-secondary-900 dark:text-white">
				<input
					type="radio"
					name="bulk-interval-mode"
					checked={custom}
					onChange={() => setMode("custom")}
				/>
				Custom:
				<input
					type="number"
					aria-label="Seconds between reports for the selected hosts"
					min={MIN_INTERVAL_S}
					max={MAX_INTERVAL_S}
					step={60}
					value={text}
					disabled={!custom}
					aria-invalid={!!check.error}
					onChange={(e) => setText(e.target.value)}
					className={`${inputClass} w-28 px-3`}
				/>
				seconds
			</label>
			<p
				className={`text-xs ${check.error ? "text-red-600 dark:text-red-400" : "text-secondary-500 dark:text-secondary-400"}`}
			>
				{check.error || `${MIN_INTERVAL_S} to ${MAX_INTERVAL_S} seconds.`}
			</p>
			<div className="flex gap-2">
				<button
					type="submit"
					className="btn-primary text-sm"
					disabled={!!check.error || busy}
				>
					{busy ? "Saving…" : "Apply interval"}
				</button>
				<button type="button" className="btn-outline text-sm" onClick={onClose}>
					Cancel
				</button>
			</div>
		</form>
	);
}

// HostChecks is one host's checks as switches, in the expanded row. While
// the watchdog is on, its last check cannot be switched off (the server
// refuses a watchdog with no checks).
function HostChecks({ host, available, canManage, busy, onChange }) {
	const on = new Set(host.collectors);
	const lastOn = host.enabled && on.size === 1;
	return (
		<>
			{lastOn && (
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-400">
					The watchdog needs at least one check. Turn another on, or turn the
					watchdog off, to switch this one off.
				</p>
			)}
			<ul
				className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3"
				aria-label={`Checks on ${host.name}`}
			>
				{available.map((name) => (
					<li key={name} className="flex items-center gap-2">
						<Switch
							checked={on.has(name)}
							disabled={!canManage || busy || (lastOn && on.has(name))}
							label={`${labelFor(name)} on ${host.name}`}
							onChange={(v) => onChange({ [name]: v })}
						/>
						<span className="text-sm text-secondary-800 dark:text-secondary-100">
							{labelFor(name)}
							{AUDIT_CHECKS.has(name) && (
								<span className="ml-1 text-xs text-secondary-500 dark:text-secondary-400">
									(needs audit rules)
								</span>
							)}
						</span>
					</li>
				))}
			</ul>
		</>
	);
}

// BulkHostSettings is every host's watchdog settings in one table, with
// the same switches as a host's Security tab and changes for many hosts at
// once. Editing needs canManage (can_manage_hosts).
export default function BulkHostSettings({ canManage }) {
	const toast = useToast();
	const queryClient = useQueryClient();
	const [state, setState] = useState("");
	const [text, setText] = useState("");
	const [selected, setSelected] = useState(() => new Set());
	const [expanded, setExpanded] = useState(() => new Set());
	const [panel, setPanel] = useState(null); // "checks" | "interval" | "off"
	const [error, setError] = useState("");

	const {
		data,
		isLoading,
		error: loadError,
		refetch,
		isFetching,
	} = useQuery({
		queryKey: hostSettingsKey,
		queryFn: () => securityAPI.listHostSettings().then((res) => res.data),
	});

	const hosts = data?.hosts ?? [];
	const available = data?.available ?? COLLECTORS.map((c) => c.name);
	const recommended = data?.recommended ?? [];
	const shown = useMemo(
		() => filterSettingsHosts(hosts, { state, text }),
		[hosts, state, text],
	);
	// Only hosts still listed are sent; one that went away is dropped.
	const chosen = useMemo(
		() => hosts.filter((h) => selected.has(h.host_id)).map((h) => h.host_id),
		[hosts, selected],
	);
	const onCount = hosts.filter((h) => h.enabled).length;

	const save = useMutation({
		mutationFn: (body) =>
			securityAPI.bulkUpdateSettings(body).then((res) => res.data),
		onMutate: () => setError(""),
		onSuccess: (res, body) => {
			toast.success(updateText(res));
			setPanel(null);
			queryClient.invalidateQueries({ queryKey: hostSettingsKey });
			queryClient.invalidateQueries({ queryKey: ["security-summary"] });
			for (const id of body.host_ids) {
				queryClient.invalidateQueries({ queryKey: ["host-security", id] });
			}
		},
		onError: (err) => setError(formatError(err)),
	});
	const busy = save.isPending;

	const toggle = (setFn) => (id) =>
		setFn((s) => {
			const next = new Set(s);
			if (next.has(id)) next.delete(id);
			else next.add(id);
			return next;
		});
	const onSelectAll = (ids, on) =>
		setSelected((s) => {
			const next = new Set(s);
			for (const id of ids) {
				if (on) next.add(id);
				else next.delete(id);
			}
			return next;
		});

	// A host with no checks on gets the recommended ones when turned on, the
	// same as the Recommended button on its Security tab.
	const setHostEnabled = (h, on) =>
		save.mutate({
			host_ids: [h.host_id],
			enabled: on,
			...(on && h.collectors.length === 0
				? { collectors: recommendedPatch(recommended) }
				: {}),
		});

	if (isLoading) {
		return (
			<Card title="Watchdog on each host">
				<p className="flex items-center gap-2 text-sm text-secondary-500 dark:text-secondary-300">
					<RefreshCw className="h-4 w-4 animate-spin" />
					Loading host settings…
				</p>
			</Card>
		);
	}
	if (loadError || !data) {
		return (
			<Card title="Watchdog on each host">
				<div className={`rounded-md border p-4 ${TONE_CLASSES.bad}`}>
					<p className="text-sm">
						Could not load host settings:{" "}
						{loadError ? formatError(loadError) : "empty response"}
					</p>
					<button
						type="button"
						className="btn-outline mt-2 text-sm"
						onClick={() => refetch()}
					>
						Try again
					</button>
				</div>
			</Card>
		);
	}

	const filtered = state !== "" || text.trim() !== "";
	const n = chosen.length;
	const hostsWord = n === 1 ? "host" : "hosts";

	return (
		<Card
			title={`Watchdog on each host (${onCount} of ${hosts.length} on)`}
			actions={
				isFetching && (
					<RefreshCw
						className="h-4 w-4 animate-spin text-secondary-400"
						aria-label="Updating"
					/>
				)
			}
		>
			<p className="mb-4 text-sm text-secondary-600 dark:text-secondary-300">
				The same settings as each host's Security tab. Select hosts to change
				them together. Agents pick up a change with their next report.
			</p>

			<div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-end">
				<div className="min-w-0 flex-1">
					<label
						htmlFor="security-settings-text"
						className="mb-1 block text-xs font-medium uppercase tracking-wider text-secondary-500 dark:text-white/80"
					>
						Search
					</label>
					<div className="relative">
						<Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-secondary-400" />
						<input
							id="security-settings-text"
							type="search"
							value={text}
							onChange={(e) => setText(e.target.value)}
							placeholder="Host name or operating system"
							className={`${inputClass} w-full pl-9 pr-3`}
						/>
					</div>
				</div>
				<div className="sm:w-48">
					<label
						htmlFor="security-settings-state"
						className="mb-1 block text-xs font-medium uppercase tracking-wider text-secondary-500 dark:text-white/80"
					>
						Watchdog
					</label>
					<div className="relative">
						<select
							id="security-settings-state"
							value={state}
							onChange={(e) => setState(e.target.value)}
							className={`${inputClass} w-full appearance-none pl-3 pr-8`}
						>
							{STATE_FILTERS.map((f) => (
								<option key={f.value} value={f.value}>
									{f.label}
								</option>
							))}
						</select>
						<ChevronDown className="pointer-events-none absolute right-2 top-1/2 h-4 w-4 -translate-y-1/2 text-secondary-400" />
					</div>
				</div>
			</div>

			{canManage && (
				<div className="mb-3 rounded-md bg-secondary-50 p-3 dark:bg-secondary-900/40">
					<div className="flex flex-wrap items-center gap-2">
						<span className="mr-1 text-sm text-secondary-700 dark:text-secondary-200">
							{n === 0
								? "Select hosts to change them"
								: `${n} ${hostsWord} selected`}
						</span>
						<button
							type="button"
							className="btn-primary text-sm"
							disabled={n === 0 || busy}
							onClick={() =>
								save.mutate({
									host_ids: chosen,
									enabled: true,
									collectors: recommendedPatch(recommended),
								})
							}
							title="Turns the watchdog on and turns on the recommended checks. Other checks stay as they are."
						>
							Turn on with recommended checks
						</button>
						<button
							type="button"
							className="btn-outline text-sm"
							disabled={n === 0 || busy}
							aria-expanded={panel === "checks"}
							onClick={() => setPanel(panel === "checks" ? null : "checks")}
						>
							Change checks
						</button>
						<button
							type="button"
							className="btn-outline text-sm"
							disabled={n === 0 || busy}
							aria-expanded={panel === "interval"}
							onClick={() => setPanel(panel === "interval" ? null : "interval")}
						>
							Set interval
						</button>
						<button
							type="button"
							className="btn-outline text-sm"
							disabled={n === 0 || busy}
							onClick={() => setPanel(panel === "off" ? null : "off")}
						>
							Turn off
						</button>
					</div>
					{panel === "off" && n > 0 && (
						<div className="mt-3 flex flex-wrap items-center gap-2">
							<span className="text-sm text-secondary-800 dark:text-secondary-100">
								Turn the watchdog off on {n} {hostsWord}? Their checks and
								history are kept.
							</span>
							<button
								type="button"
								className="btn-danger text-sm"
								disabled={busy}
								onClick={() =>
									save.mutate({ host_ids: chosen, enabled: false })
								}
							>
								{busy ? "Saving…" : `Turn off on ${n} ${hostsWord}`}
							</button>
							<button
								type="button"
								className="btn-outline text-sm"
								onClick={() => setPanel(null)}
							>
								Cancel
							</button>
						</div>
					)}
					{panel === "checks" && n > 0 && (
						<ChecksPanel
							available={available}
							recommended={recommended}
							busy={busy}
							onApply={(picks) =>
								save.mutate({ host_ids: chosen, collectors: picks })
							}
							onClose={() => setPanel(null)}
						/>
					)}
					{panel === "interval" && n > 0 && (
						<IntervalPanel
							globalInterval={data.global_interval_s}
							busy={busy}
							onApply={(v) => save.mutate({ host_ids: chosen, interval_s: v })}
							onClose={() => setPanel(null)}
						/>
					)}
				</div>
			)}

			{error && (
				<p
					role="alert"
					className={`mb-3 rounded-md border p-3 text-sm ${TONE_CLASSES.bad}`}
				>
					Not saved: {error}
				</p>
			)}

			{filtered && (
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					Showing {shown.length} of {hosts.length} hosts.
				</p>
			)}

			{shown.length === 0 ? (
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					{hosts.length === 0
						? "No hosts yet."
						: "No hosts match these filters."}
				</p>
			) : (
				<div className="overflow-x-auto">
					<table className="min-w-full divide-y divide-secondary-200 text-sm dark:divide-secondary-600">
						<thead>
							<tr className="text-left text-xs font-medium uppercase text-secondary-500 dark:text-secondary-300">
								{canManage && (
									<th className="py-2 pr-3">
										<SelectAll
											ids={shown.map((h) => h.host_id)}
											selected={selected}
											onSelectAll={onSelectAll}
										/>
									</th>
								)}
								<th className="py-2 pr-4">Host</th>
								<th className="py-2 pr-4">Watchdog</th>
								<th className="py-2 pr-4">Checks</th>
								<th className="py-2 pr-4">Interval</th>
								<th className="py-2 pr-4">Last report</th>
								<th className="py-2">Agent</th>
							</tr>
						</thead>
						<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
							{shown.map((h) => {
								const open = expanded.has(h.host_id);
								const cols = canManage ? 7 : 6;
								return [
									<tr key={h.host_id}>
										{canManage && (
											<td className="py-2 pr-3">
												<input
													type="checkbox"
													className="h-4 w-4 rounded border-secondary-300"
													aria-label={`Select ${h.name}`}
													checked={selected.has(h.host_id)}
													onChange={() => toggle(setSelected)(h.host_id)}
												/>
											</td>
										)}
										<td className="py-2 pr-4">
											<Link
												to={`/hosts/${h.host_id}?tab=security`}
												className="font-medium text-primary-600 hover:underline dark:text-primary-400"
											>
												{h.name}
											</Link>
											{h.os_type && (
												<span className="ml-2 text-xs text-secondary-500 dark:text-secondary-400">
													{h.os_type}
												</span>
											)}
										</td>
										<td className="py-2 pr-4">
											<Switch
												checked={h.enabled}
												disabled={!canManage || busy}
												label={`Watchdog on ${h.name}`}
												onChange={(v) => setHostEnabled(h, v)}
											/>
										</td>
										<td className="py-2 pr-4">
											<button
												type="button"
												aria-expanded={open}
												onClick={() => toggle(setExpanded)(h.host_id)}
												className="inline-flex items-center gap-1 text-secondary-800 hover:text-primary-600 dark:text-secondary-100 dark:hover:text-primary-400"
											>
												{open ? (
													<ChevronDown className="h-4 w-4" />
												) : (
													<ChevronRight className="h-4 w-4" />
												)}
												{h.collectors.length} of {available.length}
											</button>
										</td>
										<td className="py-2 pr-4 text-secondary-800 dark:text-secondary-100">
											{intervalText(h.effective_interval_s)}
											{h.interval_s === null && (
												<span className="ml-1 text-xs text-secondary-500 dark:text-secondary-400">
													(global)
												</span>
											)}
										</td>
										<td className="py-2 pr-4 text-secondary-700 dark:text-secondary-200">
											{h.last_report_at
												? formatRelativeTime(h.last_report_at)
												: "Never"}
										</td>
										<td className="py-2">
											{h.agent_online ? (
												<Badge tone="good">Online</Badge>
											) : (
												<Badge tone="muted">Offline</Badge>
											)}
										</td>
									</tr>,
									open && (
										<tr key={`${h.host_id}-checks`}>
											<td
												colSpan={cols}
												className="bg-secondary-50 px-3 py-3 dark:bg-secondary-900/40"
											>
												<HostChecks
													host={h}
													available={available}
													canManage={canManage}
													busy={busy}
													onChange={(patch) =>
														save.mutate({
															host_ids: [h.host_id],
															collectors: patch,
														})
													}
												/>
											</td>
										</tr>
									),
								];
							})}
						</tbody>
					</table>
				</div>
			)}
		</Card>
	);
}
