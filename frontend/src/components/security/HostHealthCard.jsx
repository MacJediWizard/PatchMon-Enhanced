import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, HeartPulse, Loader2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { formatError, hostHealthAPI } from "../../utils/api";
import { Badge, Card } from "./ui";

// What each check looks for, in words, with its current limit filled in.
const RULES = {
	host_patch_sla_breached: (t) =>
		`A security update has been waiting more than ${t} days.`,
	host_reboot_overdue: (t) =>
		`A host has needed a reboot for more than ${t} days.`,
	host_disk_filling: (t) =>
		`At the current rate, a disk will be full within ${t} days.`,
	host_inventory_stale: (t) =>
		`A host has not sent its package list for ${t} days.`,
	container_restart_loop: (t) =>
		`A container restarted ${t} or more times in 30 minutes.`,
	compliance_score_dropped: (t) =>
		`A compliance score fell ${t} or more points since the last scan.`,
	host_group_drift: (t) =>
		`A host has ${t} or more packages or config files that differ from most hosts in its group.`,
};

export const hostHealthKey = (hostId) => ["host-health", hostId ?? "all"];

const hostLink = (hostId) => `/hosts/${hostId}?tab=security`;

function CheckRow({ check, showHost, open, onToggle }) {
	const count = check.findings.length;
	const rule = RULES[check.alert_type]?.(check.threshold);
	let status;
	if (count > 0) {
		status = (
			<Badge tone={check.enabled ? "warn" : "muted"}>
				{count} {count === 1 ? "problem" : "problems"}
			</Badge>
		);
	} else {
		status = <Badge tone="good">OK</Badge>;
	}
	const Chevron = open ? ChevronDown : ChevronRight;
	return (
		<li className="py-3">
			<button
				type="button"
				onClick={onToggle}
				disabled={count === 0}
				aria-expanded={count > 0 ? open : undefined}
				className="flex w-full items-start gap-2 text-left disabled:cursor-default"
			>
				<Chevron
					className={`mt-0.5 h-4 w-4 shrink-0 text-secondary-400 ${count === 0 ? "invisible" : ""}`}
				/>
				<span className="min-w-0 flex-1">
					<span className="flex flex-wrap items-center gap-2">
						<span className="text-sm font-medium text-secondary-900 dark:text-white">
							{check.label}
						</span>
						{status}
						{!check.enabled && (
							<Badge
								tone="muted"
								title="This check's alert is turned off, so it does not send alerts. What it finds is still shown here."
							>
								Alert off
							</Badge>
						)}
					</span>
					{rule && (
						<span className="mt-0.5 block text-xs text-secondary-500 dark:text-secondary-300">
							{rule}
						</span>
					)}
				</span>
			</button>
			{open && count > 0 && (
				<ul className="mt-2 ml-6 space-y-2">
					{check.findings.map((f) => (
						<li
							key={f.ref}
							className="rounded-md border border-secondary-200 p-2 text-sm dark:border-secondary-600"
						>
							{showHost && (
								<Link
									to={hostLink(f.host_id)}
									className="font-medium text-primary-600 hover:underline dark:text-primary-400"
								>
									{f.host_name}
								</Link>
							)}
							<p className="text-secondary-700 dark:text-secondary-200">
								{f.message}
							</p>
						</li>
					))}
				</ul>
			)}
		</li>
	);
}

// HostHealthCard lists the seven host health checks and what each finds now.
// With hostId it covers that host only (host Security tab); without it, every
// host (Reporting > Insights). Findings show even when a check's alert is off.
export function HostHealthCard({ hostId }) {
	const [openTypes, setOpenTypes] = useState({});
	const { data, isLoading, error } = useQuery({
		queryKey: hostHealthKey(hostId),
		queryFn: () =>
			hostHealthAPI.getReport(hostId).then((res) => res.data.checks),
		refetchInterval: 5 * 60 * 1000,
	});

	const checks = data ?? [];
	const problems = checks.reduce((n, c) => n + c.findings.length, 0);
	const anyOff = checks.some((c) => !c.enabled);

	return (
		<Card
			title={
				<span className="flex items-center gap-2">
					<HeartPulse className="h-4 w-4" />
					{hostId ? "Health checks for this host" : "Host health"}
				</span>
			}
			actions={
				!isLoading &&
				!error && (
					<Badge tone={problems ? "warn" : "good"}>
						{problems
							? `${problems} ${problems === 1 ? "problem" : "problems"}`
							: "No problems"}
					</Badge>
				)
			}
		>
			<p className="text-xs text-secondary-500 dark:text-secondary-300">
				Everyday problems PatchMon can spot from what agents already send.
				{anyOff &&
					" Checks marked Alert off are still shown here but send no alerts. Turn them on in Reporting > Alert Lifecycle."}
			</p>
			{isLoading ? (
				<Loader2 className="mt-3 h-4 w-4 animate-spin text-secondary-400" />
			) : error ? (
				<p className="mt-3 text-sm text-red-600 dark:text-red-400">
					Could not load: {formatError(error)}
				</p>
			) : (
				<ul className="divide-y divide-secondary-200 dark:divide-secondary-600">
					{checks.map((c) => (
						<CheckRow
							key={c.alert_type}
							check={c}
							showHost={!hostId}
							open={!!openTypes[c.alert_type]}
							onToggle={() =>
								setOpenTypes((prev) => ({
									...prev,
									[c.alert_type]: !prev[c.alert_type],
								}))
							}
						/>
					))}
				</ul>
			)}
		</Card>
	);
}
