import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy } from "lucide-react";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import {
	adminHostsAPI,
	formatDate,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { ExtraPathsEditor } from "./ExtraPathsEditor";
import { FILE_STATES } from "./securityLabels";
import { Badge, Card } from "./ui";

const extraPathsKey = (hostId) => ["host-security-extra-paths", hostId];
const filesKey = (hostId) => ["host-security-files", hostId];

const SHORT_HASH = 12;

// HashCell shows the start of a file's SHA-256, the whole hash on hover, and
// a button that copies it.
function HashCell({ sha }) {
	const toast = useToast();
	if (!sha) return <span className="text-secondary-500">?</span>;
	const copy = async () => {
		try {
			await navigator.clipboard.writeText(sha);
			toast.success("Hash copied");
		} catch {
			toast.error("Could not copy. Hover over the hash to read it.");
		}
	};
	return (
		<span className="inline-flex items-center gap-1">
			<span className="font-mono text-xs" title={sha}>
				{sha.slice(0, SHORT_HASH)}
			</span>
			<button
				type="button"
				className="text-secondary-500 hover:text-secondary-800 dark:text-secondary-400 dark:hover:text-secondary-100"
				aria-label="Copy the full hash"
				title="Copy the full hash"
				onClick={copy}
			>
				<Copy className="h-3 w-3" />
			</button>
		</span>
	);
}

// WatchedFilesTable lists the config files and units the latest reports
// hashed, with their hash, package, mode, owner, modified time and where each
// stands against the baseline. mtime is null when the agent does not send
// it; pkg is "" when no package owns the file. Older servers send no state.
export function WatchedFilesTable({ files }) {
	if (files.length === 0) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-400">
				No watched files reported yet.
			</p>
		);
	}
	return (
		<div className="overflow-x-auto">
			<table className="min-w-full text-sm">
				<thead>
					<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
						<th className="py-1 pr-4 font-medium">File</th>
						<th className="py-1 pr-4 font-medium">State</th>
						<th className="py-1 pr-4 font-medium">Hash</th>
						<th className="py-1 pr-4 font-medium">Package</th>
						<th className="py-1 pr-4 font-medium">Mode</th>
						<th className="py-1 pr-4 font-medium">Owner</th>
						<th className="py-1 font-medium">Modified</th>
					</tr>
				</thead>
				<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
					{files.map((f) => {
						const state = f.state ? FILE_STATES[f.state] : null;
						return (
							<tr
								key={`${f.kind}:${f.path}`}
								className="text-secondary-700 dark:text-secondary-200"
							>
								<td className="py-1 pr-4">
									<span className="break-all font-mono text-xs">{f.path}</span>
									{f.kind === "unit" && (
										<span className="ml-2 text-xs text-secondary-500">
											unit
										</span>
									)}
								</td>
								<td className="py-1 pr-4 whitespace-nowrap">
									{state ? (
										<Badge tone={state.tone} title={state.help}>
											{state.label}
										</Badge>
									) : (
										<span className="text-xs text-secondary-500">
											{f.state || "?"}
										</span>
									)}
								</td>
								<td className="py-1 pr-4 whitespace-nowrap">
									<HashCell sha={f.sha256} />
								</td>
								<td className="py-1 pr-4 font-mono text-xs">
									{f.pkg || (
										<span className="font-sans text-secondary-500">none</span>
									)}
								</td>
								<td className="py-1 pr-4 font-mono text-xs">{f.mode || "?"}</td>
								<td className="py-1 pr-4 font-mono text-xs">
									{f.owner || "?"}
								</td>
								<td className="py-1 whitespace-nowrap text-xs">
									{f.mtime ? (
										<>
											{formatRelativeTime(f.mtime)}
											<span className="ml-2 text-secondary-500 dark:text-secondary-400">
												{formatDate(f.mtime)}
											</span>
										</>
									) : (
										"not reported"
									)}
								</td>
							</tr>
						);
					})}
				</tbody>
			</table>
		</div>
	);
}

// WatchedFilesCard lists every file the configs and services checks watch,
// with mode, owner and modified time, then the host's extra config paths
// (editable with canManage; the ones set for every host are listed).
export function WatchedFilesCard({ hostId, canManage }) {
	const toast = useToast();
	const queryClient = useQueryClient();
	const [saveError, setSaveError] = useState("");

	const paths = useQuery({
		queryKey: extraPathsKey(hostId),
		queryFn: () =>
			adminHostsAPI.getSecurityExtraPaths(hostId).then((res) => res.data),
		enabled: !!hostId,
	});
	const files = useQuery({
		queryKey: filesKey(hostId),
		queryFn: () =>
			adminHostsAPI.getSecurityFiles(hostId).then((res) => res.data),
		enabled: !!hostId,
	});
	const save = useMutation({
		mutationFn: (list) => adminHostsAPI.updateSecurityExtraPaths(hostId, list),
		onMutate: () => setSaveError(""),
		onSuccess: (res) => {
			queryClient.setQueryData(extraPathsKey(hostId), res.data);
			toast.success("Watched paths saved. The agent picks them up shortly.");
		},
		onError: (err) => setSaveError(formatError(err)),
	});

	const global = paths.data?.global ?? [];
	// Global paths left out because the agent takes at most 50 in all, host
	// paths first. Older servers do not send this.
	const dropped = Array.isArray(paths.data?.dropped) ? paths.data.dropped : [];
	const fileList = Array.isArray(files.data?.files) ? files.data.files : [];

	return (
		<Card title="Watched files">
			<p className="mb-2 text-sm text-secondary-600 dark:text-secondary-300">
				Each file the config files and services checks watch, from the latest
				report: whether it matches the known-good list, its hash, the package it
				comes from, its permissions and its last change.
			</p>
			<div className="mb-4">
				{files.isLoading ? (
					<p className="text-sm text-secondary-500">Loading…</p>
				) : files.error ? (
					<p className="text-sm text-red-700 dark:text-red-300">
						Could not load the watched files: {formatError(files.error)}
					</p>
				) : (
					<WatchedFilesTable files={fileList} />
				)}
			</div>
			<p className="mb-3 text-sm text-secondary-600 dark:text-secondary-300">
				The config files check hashes a built-in list of system files. Add your
				own files for this host here; a change raises a "Config file changed"
				event like the built-in ones.
			</p>
			{paths.isLoading ? (
				<p className="text-sm text-secondary-500">Loading…</p>
			) : paths.error ? (
				<p className="text-sm text-red-700 dark:text-red-300">
					Could not load the watched paths: {formatError(paths.error)}
				</p>
			) : (
				<>
					<ExtraPathsEditor
						paths={paths.data?.paths ?? []}
						canEdit={canManage}
						saving={save.isPending}
						serverError={saveError}
						onSave={(list) => save.mutate(list)}
						label="Extra files for this host"
					/>
					<div className="mt-4">
						<h5 className="text-sm font-medium text-secondary-900 dark:text-white">
							Watched on every host
						</h5>
						<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
							Set in Settings &gt; Security watchdog.
						</p>
						{global.length === 0 ? (
							<p className="mt-1 text-sm text-secondary-500 dark:text-secondary-400">
								None.
							</p>
						) : (
							<ul className="mt-1 space-y-1 font-mono text-xs text-secondary-800 dark:text-secondary-100">
								{global.map((p) => (
									<li key={p} className="break-all">
										{p}
									</li>
								))}
							</ul>
						)}
						{dropped.length > 0 && (
							<div
								role="alert"
								className="mt-2 rounded border border-warning-300 bg-warning-50 p-2 text-sm text-warning-800 dark:border-warning-700 dark:bg-warning-900/20 dark:text-warning-200"
							>
								<p>
									The agent watches at most 50 paths, this host's first. These{" "}
									{dropped.length === 1
										? "path is"
										: `${dropped.length} paths are`}{" "}
									not watched on this host:
								</p>
								<ul className="mt-1 space-y-1 font-mono text-xs">
									{dropped.map((p) => (
										<li key={p} className="break-all">
											{p}
										</li>
									))}
								</ul>
							</div>
						)}
					</div>
				</>
			)}
		</Card>
	);
}
